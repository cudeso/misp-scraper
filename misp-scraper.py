# The release tag must be "v" followed by this, the release workflow checks it.
__version__ = "1.0.0"

import feedparser
import io
import logging
import os
import json
import redis
import sys
from pymisp import *
import urllib3
from urllib import parse
import requests
from curl_cffi import requests as cf_requests
from bs4 import BeautifulSoup
from markdownify import markdownify
from pypdf import PdfReader
import html
import time
import re
import hashlib
from flask import Flask, render_template, request, url_for, flash, redirect
sys.path.insert(0, "/var/www/MISP/misp-custom/scripts/misp-scraper")
from urllib.parse import urlparse
from scraper import *
# For settings an older scraper.py may not have
import scraper as scraper_settings


# Settings an entry of misp_instances can set. What an entry leaves out comes from the top-level setting.
MISP_INSTANCE_SETTINGS = ["misp_url", "misp_key", "misp_verifycert", "misp_distribution", "misp_threat_level_id",
                          "misp_analysis_level", "misp_scraper_event", "misp_retentiontime", "misp_scraper_tags",
                          "misp_scraper_tags_local", "misp_warninglist", "misp_warninglist_required_strings",
                          "misp_hard_delete_on_cleanup", "misp_scraper_tags_prefix", "extract_elements",
                          "autodelete_when_no_required_strings", "autodelete_when_assumed_errors"]

# Usually gone an hour later: the article is fetched again on the next cron run, up to fetch_attempts times
TEMPORARY_HTTP_STATUS = [408, 425, 429, 500, 502, 503, 504]
# A retry that no cron run publishes again is dropped after two days
RETRY_TTL = 2 * 24 * 3600

# Dropped from article URLs, as are utm_*. Other query parameters are kept: some sites use them to identify the article.
TRACKING_PARAMETERS = ["fbclid", "gclid", "msclkid", "mc_cid", "mc_eid", "_hsenc", "_hsmi"]


def normalise_url(link) -> str:
    """ Article URL as stored in the event, so the same article gets the same URL whichever feed brings it in """
    parsed = urlparse(link)
    if parsed.scheme not in ["http", "https"] or not parsed.netloc:
        return link

    query = []
    for parameter in parsed.query.split("&"):
        name = parameter.split("=")[0].lower()
        if parameter and not name.startswith("utm_") and name not in TRACKING_PARAMETERS:
            query.append(parameter)
    return parse.urlunparse(("https", parsed.netloc.lower(), parsed.path.rstrip("/") or "/", parsed.params, "&".join(query), ""))


def is_pdf(response) -> bool:
    """ The fetched article is a PDF, by its Content-Type or, for servers that send another one, by the file itself """
    content_type = response.headers.get("content-type") or ""
    return "application/pdf" in content_type.lower() or response.content[:1024].lstrip().startswith(b"%PDF-")


def fetch_article(link) -> dict:
    """ Fetch an article once for all MISP instances: {"status": ...} for an HTTP error, otherwise {"pdf": ...} or
        {"rawhtml": ...}. {"error": ...} if it could not be fetched, such as a timeout; MISP then imports it from the URL. """
    try:
        response = cf_requests.get(link, impersonate="chrome", timeout=30)
    except Exception as e:
        logging.warning("Unable to pre-fetch raw HTML for {} {}".format(link, e))
        return {"error": str(e)}
    if not response.ok:
        return {"status": response.status_code}
    if is_pdf(response):
        return {"pdf": response.content}
    return {"rawhtml": response.text}


# Removed whatever their size, as the scraper always did
REMOVED_TAGS = ["script", "head", "header", "footer", "meta", "link", "nav", "style"]
# What a page has around the article
CLUTTER_TAGS = REMOVED_TAGS + ["aside", "form", "iframe", "noscript", "button", "svg"]
CLUTTER_ROLES = ["complementary", "navigation", "dialog"]
# Whole words of a class or id: "post-sidebar" and "share_buttons", not "shared"
CLUTTER_WORDS = {"sidebar", "related", "share", "sharing", "newsletter", "subscribe", "comment", "comments",
                 "reply", "replies", "breadcrumb", "breadcrumbs", "popular", "trending", "modal", "popup", "cookie"}
# A short block that starts what comes after the article
CLOSING = re.compile(
    r"^\W*(?:found this article interesting|share(?: this| on|:|\s*$)|tweet\b|top stories|related (?:articles|posts|stories|news)|"
    r"you (?:may|might) also like|recommended (?:for you|reading|articles|posts|stories)|subscribe\b|sign up\b|"
    r"get the latest|leave a (?:comment|reply)|about the author|(?:tags?|keywords)\s*(?::|$)|filed under|more (?:from|stories|news)\b|"
    r"more about\s*$|posted in\s*$|written by\s*$|was this (?:article|post) helpful|(?:previous|next) (?:blog )?(?:post|article)\b|"
    r"hot this week|popular (?:posts|stories)|trending\b|latest (?:news|posts)|featured resources|weekly recap|reacties\b)",
    re.IGNORECASE)
# Less text than this and the article was not found
ARTICLE_MIN_TEXT = 200
# Table cells with the line numbers of a code highlighter: Crayon, SyntaxHighlighter, Pygments, highlight.js
LINE_NUMBER_CLASSES = {"crayon-nums", "gutter", "linenos", "line-numbers", "hljs-ln-numbers"}


def to_markdown(html) -> str:
    """ _ and * are not escaped: they are in file names, paths and URLs, which MISP extracts from the report """
    return markdownify(html, heading_style='ATX', strip=['a', 'img'], escape_underscores=False, escape_asterisks=False)


def code_blocks(soup) -> None:
    """ Code of a highlighter as <pre>, not as a table with the line numbers in the first column """
    for block in soup.select("div.crayon-syntax, div.urvanov-syntax-highlighter-syntax"):
        # Crayon has a plain copy of the code, without the toolbar and line numbers
        plain = block.select_one("textarea[class*=plain]")
        if plain:
            pre = soup.new_tag("pre")
            pre.string = plain.get_text()
            block.replace_with(pre)

    for table in soup.find_all("table"):
        cells = table.find_all("td")
        code = [cell for cell in cells if LINE_NUMBER_CLASSES.isdisjoint(cell.get("class", []))]
        if len(code) == len(cells):
            continue
        lines = []
        for cell in code:
            rows = cell.select(".crayon-line, div.line")
            lines += [row.get_text() for row in rows] if rows else [cell.get_text()]
        pre = soup.new_tag("pre")
        pre.string = "\n".join(lines)
        table.replace_with(pre)


def same_title(heading, title) -> bool:
    """ A heading is the article title. The page title often adds the site name to it. """
    heading = " ".join(re.findall(r"\w+", heading.lower()))
    title = " ".join(re.findall(r"\w+", (title or "").lower()))
    return len(heading) >= 10 and len(title) >= 10 and (heading in title or title in heading)


def find_title_heading(soup, title):
    """ The <h1> with the article title, or the only <h1> of the page """
    headings = soup.find_all("h1")
    for heading in headings:
        if same_title(heading.get_text(" "), title):
            return heading
    return headings[0] if len(headings) == 1 else None


def find_article(soup, heading, selector):
    """ The element with the article and how it was found. The whole page if it is not found. """
    def around_heading_or_only(name):
        if heading and heading.find_parent(name):
            return heading.find_parent(name)
        tags = soup.find_all(name)
        return tags[0] if len(tags) == 1 else None

    candidates = [("selector", soup.select_one(selector) if selector else None),
                  ("articleBody", soup.find(attrs={"itemprop": "articleBody"})),
                  ("article", around_heading_or_only("article")),
                  ("main", around_heading_or_only("main"))]
    for found_by, article in candidates:
        if article and len(article.get_text(" ", strip=True)) >= ARTICLE_MIN_TEXT:
            return article, found_by
    return soup, "page"


def is_clutter(tag) -> bool:
    if tag.name in CLUTTER_TAGS or tag.get("role") in CLUTTER_ROLES:
        return True
    names = "{} {}".format(" ".join(tag.get("class", [])), tag.get("id") or "")
    return not CLUTTER_WORDS.isdisjoint(re.split(r"[\W_]+", names.lower()))


def remove_clutter(article, heading) -> None:
    """ Remove what is not the article. Never the title heading or what holds it, nor most of the article: that is
        a wrapper with a class like "has-sidebar", or a page in one <form>. """
    keep = {id(tag) for tag in heading.parents} | {id(heading)} if heading else set()
    half = len(article.get_text()) / 2
    for tag in article.find_all(True):
        if tag.decomposed or id(tag) in keep or not is_clutter(tag):
            continue
        if tag.name in REMOVED_TAGS or len(tag.get_text()) <= half:
            tag.decompose()


def markdown_blocks(text) -> list:
    """ The blocks of Markdown between blank lines. A fenced code block is one block, with its blank lines. """
    blocks = [""]
    fenced = False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if line.strip() or fenced:
            blocks[-1] += line + "\n"
        elif blocks[-1]:
            blocks.append("")
    return [block.strip() for block in blocks if block.strip()]


def trim_report(text, title, trim_start) -> str:
    """ Cut the Markdown of an article to the title and what follows, up to the share buttons, related posts or comments """
    blocks = markdown_blocks(text)
    start = 0
    if trim_start:
        headings = [i for i, block in enumerate(blocks) if block.startswith("# ")]
        titles = [i for i in headings if same_title(blocks[i], title)]
        if titles:
            start = titles[0]
        elif headings and headings[0] < len(blocks) / 2:
            start = headings[0]

    kept = []
    length = 0
    for i, block in enumerate(blocks[start:]):
        marker = len(block) <= 160 and not block.startswith("```") and CLOSING.match(block.splitlines()[0])
        # Not the title, it can look like a marker: "Weekly Recap: ..."
        if marker and not (i == 0 and block.startswith("#")):
            if length >= 400:
                break
            # A marker above the article, e.g. a share bar
            continue
        if "\n" not in block and re.match(r"\W*related\W*:", block, re.IGNORECASE):
            continue
        kept.append(block)
        length += len(block)

    report = "\n\n".join(kept)
    if len(report) < 300 or len(report) < len(text) / 5:
        return text
    return report


class MispScraperFeedparser():
    def __init__(self) -> None:
        config = MispScraperConfig()
        self.config = config

        self.feed_list: dict
        self.url_list: dict

        self.feed_list = []
        self.url_list = []

    def _get_entry_date(self, entry) -> str | bool:
        """ Get the publication date (YYYY-MM-DD) of a feed entry, or False if there is none """
        for key in ["published_parsed", "updated_parsed"]:
            parsed = entry.get(key)
            if parsed:
                return time.strftime("%Y-%m-%d", parsed)
        return False

    def _get_urls_feed(self, rss_feed, rss_feed_title, rss_feed_tags) -> dict:
        """ Get all the URLs contained in a feed"""
        urls = []
        if rss_feed:
            started = time.monotonic()
            try:
                parsed_feed_url = urlparse(rss_feed)
                if parsed_feed_url.scheme in ["http", "https"]:
                        # Try curl_cffi first. Fall back to plain requests.
                        try:
                            response = cf_requests.get(rss_feed, impersonate="chrome", timeout=30)
                            response.raise_for_status()
                            rss_feed_content = feedparser.parse(response.content)
                        except Exception as curl_err:
                            logging.warning("curl_cffi failed for {}, retrying with requests: {}".format(rss_feed, curl_err))
                            _headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"}
                            response = requests.get(rss_feed, timeout=30, headers=_headers)
                            response.raise_for_status()
                            rss_feed_content = feedparser.parse(response.content)
                else:
                    rss_feed_content = feedparser.parse(rss_feed)
                if not rss_feed_content.bozo:
                    if len(rss_feed_content) > 0:
                        feed_entries = len(rss_feed_content)
                        for entry in rss_feed_content.entries:
                            title = entry.get('title', 'No title')
                            link = entry.get('link', False)
                            published = self._get_entry_date(entry)
                            if link:
                                logging.debug("Found URL {} {} {}".format(rss_feed, title, link))
                                urls.append({"feed_title": rss_feed_title, "feed": rss_feed, "title": title, "link": link, "published": published, "feed_tags": rss_feed_tags})
                else:
                    # The RSS feed has malformed XML; still try to extract some URLs
                    if len(rss_feed_content) > 0:
                        for entry in rss_feed_content.entries:
                            title = entry.get('title', 'No title')
                            link = entry.get('link', False)
                            published = self._get_entry_date(entry)
                            if link:
                                logging.debug("Found URL - despite malformed XML- {} {} {}".format(rss_feed, title, link))
                                urls.append({"feed_title": rss_feed_title, "feed": rss_feed, "title": title, "link": link, "published": published, "feed_tags": rss_feed_tags})

                    bozo_exception = rss_feed_content.get('bozo_exception', '')
                    logging.error("Error when parsing RSS data for {} {}".format(rss_feed, bozo_exception))
                logging.info("Fetched RSS feed {} in {:.2f}s with {} URL(s)".format(rss_feed, time.monotonic() - started, len(urls)))
            except requests.exceptions.Timeout:
                logging.error("Timeout when accessing RSS feed {}".format(rss_feed))
            except requests.exceptions.RequestException as e:
                logging.error("HTTP error when accessing RSS feed {} {}".format(rss_feed, e))
            except Exception as e:
                logging.error("Error when accessing RSS feed {} {}".format(rss_feed, e))
        return urls

    def _get_rss(self) -> dict:
        """ Internal function. Loads the RSS data per feed. """
        feeds = []
        if len(self.feed_list) > 0:
            total = len(self.feed_list)
            for index, feed in enumerate(self.feed_list, start=1):
                logging.info("Processing feed {}/{}: {}".format(index, total, feed.get("url", "unknown")))
                logging.debug("Parse feed {}".format(feed))
                r = self._get_urls_feed(feed["url"], feed["title"], feed["tags"])
                feeds = feeds + r
        return feeds

    def get_urls(self) -> dict:
        """ Returns the list of URLs """
        return self.url_list

    def fetch_rss(self) -> bool:
        """ Load the RSS data, and get all the URLs contained in the RSS data """
        if len(self.feed_list) > 0:
            started = time.monotonic()
            logging.info("Starting RSS fetch for {} feed(s)".format(len(self.feed_list)))
            self.url_list = self._get_rss()
            logging.info("Finished RSS fetch in {:.2f}s with {} URL(s)".format(time.monotonic() - started, len(self.url_list)))
            return True
        else:
            logging.error("Unable to fetch RSS because there are no feeds loaded")
            return False

    def load_feeds(self, filepath: str) -> bool:
        """ Load feeds from a JSON file """
        if filepath and os.path.exists(filepath):
            f = open(filepath)
            data = json.load(f)
            if "feeds" in data:
                self.feed_list = data.get("feeds")
                logging.info("{} feeds loaded".format(len(self.feed_list)))
                return True
        else:
            logging.error("No feeds loaded")
            return False

    def get_feeds(self) -> dict:
        """ Return the list of loaded feeds"""
        return self.feed_list

    def debug_load_urls(self, urls) -> bool:
        """ Debug function to load a set of URLS"""
        self.url_list = urls

    def fetch_rawhtml(self, url) -> str:
        """Fetch URL content with browser impersonation for Cloudflare-protected pages."""
        if not url:
            return False
        try:
            response = cf_requests.get(url, impersonate="chrome", timeout=30)
            response.raise_for_status()
            # Not HTML. The report is made from the PDF when the event is created.
            if is_pdf(response):
                logging.debug("{} is a PDF, not passing it as raw HTML".format(url))
                return False
            return response.text
        except requests.exceptions.Timeout:
            logging.error("Timeout when fetching raw HTML for {}".format(url))
            return False
        except Exception as e:
            logging.error("Unable to fetch raw HTML for {} {}".format(url, e))
            return False

    def get_page_title(self, url, rawhtml=False) -> str:
        page_title = ""

        if not rawhtml:
            rawhtml = self.fetch_rawhtml(url)
            if not rawhtml:
                return page_title
        soup = BeautifulSoup(rawhtml, 'html.parser')
        for title in soup.find_all('title'):
            page_title = "{} {}".format(page_title, title.get_text())
        return page_title.strip()


class MispScraperRedis():
    def __init__(self) -> None:
        config = MispScraperConfig()
        self.config = config

        self.redis = redis.Redis(host=config.redis_host, port=config.redis_port, password=config.redis_password, decode_responses=True)
        # Every article goes to each of them
        self.misp_scraper_events = [MispScraperEvent(instance) for instance in config.misp_instances]
        self.channel = config.redis_channel
        self.scraper_redis_sleep = config.redis_scraper_redis_sleep

    def publish(self, message) -> bool:
        """ Publish to Redis"""
        try:
            if message:
                logging.debug("Publish redis {}".format(message["link"]))
                self.redis.publish(self.channel, json.dumps(message))
        except Exception as e:
            logging.error("Unable to publish message {} {}".format(json.dumps(message), e))

    def retry_key(self, link) -> str:
        return "{}:retry:{}".format(self.channel, hashlib.sha1(normalise_url(link).encode()).hexdigest())

    def retry_later(self, link, message, article) -> bool:
        """ Store the message for the next cron run when the fetch failed for a reason that is usually temporary,
            until the last of fetch_attempts. Not only feed articles: a manual submit is never sent again. """
        key = self.retry_key(link)
        try:
            if "error" in article or article.get("status") in TEMPORARY_HTTP_STATUS:
                attempt = self.redis.hincrby(key, "attempts", 1)
                self.redis.expire(key, RETRY_TTL)
                if attempt < self.config.fetch_attempts:
                    self.redis.hset(key, "message", json.dumps({k: v for k, v in message.items() if k != "rawhtml"}))
                    logging.warning("Fetching {} failed with {}, attempt {} of {}; trying again on the next cron run".format(
                        link, article.get("error") or "HTTP {}".format(article.get("status")), attempt, self.config.fetch_attempts))
                    return True
            self.redis.delete(key)
        # The same for each MISP: they all get the event, as when there was no retry
        except redis.RedisError as e:
            logging.error("Unable to store {} to fetch it again, creating the event: {}".format(link, e))
        return False

    def retries(self) -> dict:
        """ The messages stored by retry_later, by key """
        retries = {}
        for key in self.redis.scan_iter(match="{}:retry:*".format(self.channel)):
            message = self.redis.hget(key, "message")
            if message:
                retries[key] = json.loads(message)
        return retries

    def subscribe(self) -> bool:
        """ Subscribe to the Redis messages and create MISP events for incoming messages"""
        sub = self.redis.pubsub()
        sub.subscribe(self.channel)
        logging.info("Starting subscribe for MISP {}".format(", ".join(e.name for e in self.misp_scraper_events)))
        for message in sub.listen():
            if message["type"] != "message":
                continue

            link = ""
            try:
                data = json.loads(message["data"])
                link = data.get("link", "").strip()
                feed = data.get("feed", "")
                feed_title = data.get("feed_title", "")
                feed_tags = data.get("feed_tags", [])
                title = data.get("title", "")
                rawhtml = data.get("rawhtml", False)
                additional_attributes = data.get("additional_attributes", [])
                published = data.get("published", False)

                if not link and not rawhtml:
                    logging.error("Skipping message from {} without a link or raw HTML".format(feed_title))
                    continue

                if not link.startswith(("http://", "https://")):
                    link = "https://{}".format(link)

                manual = feed == self.config.manual_feedsource
                # Fetched once, for the MISP instances that need it
                article = None
                for misp_scraper_event in self.misp_scraper_events:
                    # A MISP that is down or fails does not stop the others
                    try:
                        if not misp_scraper_event.connect():
                            continue

                        # One event per article, whichever feeds bring it in.
                        if not manual:
                            existing_event = misp_scraper_event.find_existing_event(link)
                            if existing_event:
                                logging.info("{} from feed {} was already collected in event {} on MISP {}".format(link, feed_title, existing_event, misp_scraper_event.name))
                                misp_scraper_event.add_data_collection_source(existing_event, feed_title)
                                continue

                        if not title:
                            f = MispScraperFeedparser()
                            if rawhtml:
                                title = f.get_page_title(False, rawhtml) or "Raw HTML"
                            else:
                                title = f.get_page_title(link) or link

                        # Avoid adding a manual submit twice
                        if manual and misp_scraper_event.find_manual_event(title, feed_title):
                            continue

                        if article is None and not rawhtml:
                            article = fetch_article(link)
                            # Before any MISP has an event for it, or the next cron run skips the article
                            if self.retry_later(link, data, article):
                                break
                        misp_scraper_event.create_event(feed_title, feed, title, link, feed_tags, rawhtml, additional_attributes, published, article)
                        time.sleep(self.scraper_redis_sleep)
                    except Exception as e:
                        logging.error("Unable to handle message for link {} on MISP {} {}".format(link, misp_scraper_event.name, e))
            except Exception as e:
                logging.error("Unable to handle message for link {} {}".format(link, e))


class MispScraperEvent():
    def __init__(self, instance) -> None:
        """ Events in one MISP, an entry of config.misp_instances """
        config = MispScraperConfig()
        self.name = instance["name"]
        for setting in MISP_INSTANCE_SETTINGS:
            setattr(self, setting, instance[setting])

        self.rawhtml_distribution = config.rawhtml_distribution
        self.rawhtml_sharing_group_id = config.rawhtml_sharing_group_id
        self.manual_feedsource = config.manual_feedsource
        self.attach_pdf = config.attach_pdf
        self.add_source_website_as_tag = config.add_source_website_as_tag
        self.own_site_subdomains = config.own_site_subdomains
        self.article_selectors = config.article_selectors

        self.misp_headers = {
            "Authorization": self.misp_key,
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest"
        }

        self.misp = None

    def connect(self) -> bool:
        """ PyMISP connects when it is created. Done when first needed, so a MISP that is down does not stop the others. """
        if self.misp is None:
            try:
                # Only a connect timeout: a MISP that does not answer would hold up the others, a slow search is fine
                self.misp = PyMISP(self.misp_url, self.misp_key, self.misp_verifycert, timeout=(10, None))
            except PyMISPError as e:
                logging.error("Unable to connect to MISP {} {}".format(self.name, e))
                return False
        return True

    def _add_attribute(self, event, category, type, comment, value, correlate=False) -> bool:
        """ Add an attribute to a MISP event """
        indicator = MISPAttribute()
        indicator.category = category
        indicator.type = type
        indicator.value = value
        indicator.comment = comment
        indicator.disable_correlation = correlate
        res = self.misp.add_attribute(event, indicator)
        if 'errors' in res:
            logging.error("Unable to add attribute {} to event {}".format(value, event.uuid))
            return False
        return True

    def _article_selector(self, link):
        """ The selector in article_selectors for the site of link, or one of its parent domains """
        host = urlparse(link).hostname or ""
        for site, selector in self.article_selectors.items():
            if host == site or host.endswith("." + site):
                return selector
        return None

    def _convert_raw_html(self, rawhtml, link="", title="") -> str:
        """ The article in a raw HTML page as Markdown, without the menus, share buttons, related posts and comments """
        if not rawhtml:
            return False

        page = BeautifulSoup(rawhtml, 'html.parser')
        code_blocks(page)
        for tag in page.find_all(REMOVED_TAGS):
            tag.decompose()
        whole_page = to_markdown(str(page))

        soup = BeautifulSoup(rawhtml, 'html.parser')
        code_blocks(soup)
        heading = find_title_heading(soup, title)
        article, found_by = find_article(soup, heading, self._article_selector(link))
        remove_clutter(article, heading)
        # A <main> or the whole page still has the menus above the article
        report = trim_report(to_markdown(str(article)), title, found_by in ["main", "page"])
        # When the rules do not fit the page, the page with its clutter is better than losing the article.
        # Not for a selector of the site: a short article on a page with a lot around it is a small part of the page.
        if len(report) < 300 or (found_by != "selector" and len(report) < len(whole_page) / 5):
            logging.debug("Using the whole page of {} as report".format(link))
            return whole_page
        return report

    def _convert_pdf(self, pdf, link) -> str:
        """ Text of a PDF. Empty when it has none, such as a scanned PDF, or cannot be read. """
        try:
            pages = [page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages]
        except Exception as e:
            logging.error("Unable to read PDF {} {}".format(link, e))
            return ""
        return "\n\n".join(page.strip() for page in pages if page.strip())

    def _tag(self, uuid, tag, local=False) -> None:
        """ Tag an event and log failures (e.g. missing Tagger / Tag Editor permission) """
        res = self.misp.tag(uuid, tag, local=local)
        if isinstance(res, dict) and "errors" in res:
            logging.error("Unable to add tag {} to {}: {}".format(tag, uuid, res["errors"]))

    def add_data_collection_source(self, uuid, feed) -> None:
        """ Tag an event with the feed that reported the article """
        self._tag(uuid, "{}:data-collection-source:{}".format(self.misp_scraper_tags_prefix, feed), local=True)

    def find_existing_event(self, link) -> str | None:
        """ UUID of the event the scraper already created for an article. None if there is none, or if we could not check. """
        # Links without a host, such as "https://" for an empty link, would all match each other
        if not urlparse(link).hostname:
            return None
        if not self.misp_scraper_tags_local:
            logging.warning("Not checking if {} was already collected on MISP {}, misp_scraper_tags_local is empty".format(link, self.name))
            return None

        # Also the link as received, that is how events from before the normalisation store it
        try:
            res = self.misp.search(controller="attributes", type_attribute="link", category="External analysis",
                                   value=[normalise_url(link), link], tags=self.misp_scraper_tags_local)
        except Exception as e:
            res = {"errors": e}
        if "errors" in res:
            logging.warning("Unable to check if {} was already collected on MISP {}, creating the event: {}".format(link, self.name, res["errors"]))
            return None

        # The article link, not the feed URL
        for attribute in res.get("Attribute", []):
            if attribute.get("comment") == "Blog URL" and "uuid" in attribute.get("Event", {}):
                return attribute["Event"]["uuid"]
        return None

    def find_manual_event(self, title, feed_title) -> bool:
        """ A manual submit with this title is already in MISP. False if there is none, or if we could not check. """
        misp_title = "{}{}".format(self.misp_scraper_event, title).strip()
        misp_tag = "{}:data-collection-source:{}".format(self.misp_scraper_tags_prefix, feed_title)
        res = self.misp.search(eventinfo=misp_title, tags=[misp_tag], pythonify=True)
        if isinstance(res, dict) and "errors" in res:
            logging.warning("Unable to check if {} was already submitted to MISP {}, creating the event: {}".format(misp_title, self.name, res["errors"]))
            return False
        if len(res) > 0:
            logging.debug("Skipping creation of MISP event {} on MISP {}, already there.".format(misp_title, self.name))
            return True
        return False

    def _flag_http_error(self, event, link, status) -> None:
        """ Tag or delete an event for which the article could not be fetched """
        logging.error("Got HTTP {} for {} in event {} on MISP {}".format(status, link, event.uuid, self.name))
        if self.autodelete_when_assumed_errors:
            self.misp.delete_event(event.uuid)
            logging.debug("Deleting event for {}".format(link))
        else:
            self._tag(event.uuid, "misp-scraper:HTTP={}".format(status))

    def _process_report(self, event, link, report_id, extract_elements) -> bool:
        """ Check a new report for the required strings, and extract its elements. False if the event was deleted. """
        required_string_match = self._verify_required_strings(event)
        if self.autodelete_when_no_required_strings and required_string_match is False:
            self.misp.delete_event(event.id)
            logging.debug("Delete event because no required string matches found")
            return False

        if extract_elements:
            event_url = "{}/eventReports/extractAllFromReport/{}.json".format(self.misp_url, report_id)
            data = "data[EventReport][tag_event]=1&data[EventReport][id]={}".format(report_id)
            requests.post(event_url, data=data, headers=self.misp_headers, verify=self.misp_verifycert)
            logging.debug("Scraped and extracted {}".format(link))

        return True

    def _add_report_content(self, event, link, content, source, extract_elements) -> bool:
        """ Add a report with content the scraper made, from raw HTML or a PDF """
        misp_report = MISPEventReport()
        misp_report.name = "Report from {} {}".format(source, normalise_url(link))
        misp_report.content = content
        report = self.misp.add_event_report(str(event.id), misp_report)
        if 'EventReport' in report and 'id' in report['EventReport']:
            logging.debug("{} added as report".format(source))
            return self._process_report(event, link, report['EventReport']['id'], extract_elements)
        logging.error("Unable to add report from {} to event {} on MISP {}".format(source, event.uuid, self.name))
        return False

    def _add_misp_report(self, event, link, extract_elements, rawhtml=False, article=None, title="") -> bool:
        """ Add a MISP report to a MISP event. article is what fetch_article returned for link, fetched here if None. """
        pdf = None
        if not rawhtml and link:
            if article is None:
                article = fetch_article(link)
            if "status" in article:
                self._flag_http_error(event, link, article["status"])
                return False
            pdf = article.get("pdf")
            rawhtml = article.get("rawhtml", False)

        if pdf is not None:
            text = self._convert_pdf(pdf, link)
            if not text:
                logging.warning("No text in PDF {}, not adding a report".format(link))
                self._tag(event.uuid, "misp-scraper:PDF=no-text")
                return False
            return self._add_report_content(event, link, text, "PDF", extract_elements)

        elif rawhtml:
            return self._add_report_content(event, link, self._convert_raw_html(rawhtml, link, title), "raw HTML", extract_elements)

        elif link:
            event_url = "{}/eventReports/importReportFromUrl/{}.json".format(self.misp_url, str(event.id))
            data = "data[EventReport][url]={}".format(parse.quote_plus(link))
            res = requests.post(event_url, data=data, headers=self.misp_headers, verify=self.misp_verifycert)
            # We don't get the HTTP errors when creating the report; doing some assumptions
            if "EventReport" not in res.json():
                self._flag_http_error(event, link, 404)
            elif "403 Forbidden" in res.json()["EventReport"]["content"]:  # Happens for Red Canary
                self._flag_http_error(event, link, 403)
            else:
                report_id = int(res.json()["EventReport"]["id"])
                if report_id > 0:
                    return self._process_report(event, link, report_id, extract_elements)
            return False

    def _verify_required_strings(self, event) -> bool | None:
        """ Verify if there are strings (or substrings) present in the scraped site. None when we could not check. """
        if not event or self.misp_warninglist_required_strings < 1:
            return None

        try:
            alert_values = self.misp.get_warninglist(self.misp_warninglist_required_strings, pythonify=True)
            event_reports = self.misp.get_event_reports(event.id)
            if not event_reports:
                logging.error("No event report to match the required strings against for {}".format(event.uuid))
                return None
            first_event_report = event_reports[0]['EventReport']['id']
            event_report_content = self.misp.get_event_report(first_event_report)['EventReport']['content'] or ""

            match = False
            for el in alert_values.WarninglistEntry:
                value = el["value"]
                if not value:
                    continue
                escaped_value = re.escape(value)
                if re.search(r"\b{}\b".format(escaped_value), event_report_content, re.I):
                    self._tag(event.uuid, "scraper:matchstring={}".format(value))
                    logging.debug("Event report matches string {}".format(value))
                    match = True

                elif re.search(escaped_value, event_report_content, re.I):
                    self._tag(event.uuid, "scraper:matchsubstring={}".format(value))
                    logging.debug("Event report matches substring {}".format(value))
                    match = True

            return match

        except Exception as e:
            logging.error("Failed to parse warninglist for required strings {} on MISP {} {}".format(self.misp_warninglist_required_strings, self.name, e))
            return None

    def cleanup_event(self, event) -> bool:
        """ Remove unwanted attributes from an event"""
        if event and self.misp_warninglist > 0:
            try:
                cleanup_values = self.misp.get_warninglist(self.misp_warninglist, pythonify=True)
                cleaned_any = False
                for el in cleanup_values.WarninglistEntry:
                    value = el["value"]
                    to_cleanup = self.misp.search('attributes', value=value, eventid=event.id)
                    if "Attribute" in to_cleanup and len(to_cleanup["Attribute"]) > 0:
                        for attribute in to_cleanup["Attribute"]:
                            attribute_id = attribute["id"]
                            self.misp.delete_attribute(attribute_id, hard=self.misp_hard_delete_on_cleanup)
                            logging.info("Clean up attribute {} - {}".format(attribute_id, value))
                            cleaned_any = True
                return cleaned_any

            except Exception as e:
                logging.error("Failed to parse warninglist for cleanup of attributes {} on MISP {} {}".format(self.misp_warninglist, self.name, e))
                return False
        else:
            return False

    def _extract_primary_data_source(self, link):
        parsed_url = urlparse(link)
        hostname = parsed_url.hostname
    
        try:
            ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
            if ip_pattern.match(hostname):
                primary_data_source = "direct-ip"
            else:
                host = hostname.rstrip(".").removeprefix("www.")
                for platform in self.own_site_subdomains:
                    if host == platform:
                        return platform
                    if host.endswith("." + platform):
                        publication = host.removesuffix("." + platform).split(".")[-1]
                        return "{}.{}".format(publication, platform)

                # Split the hostname into parts and keep the last two segments
                parts = hostname.split('.')
                if len(parts) > 2:
                    hostname = '.'.join(parts[-2:])
                primary_data_source = hostname
        except Exception as e:
            primary_data_source = False
            
        return primary_data_source
    
    def create_event(self, feed, feedsource, title, link, feed_tags, rawhtml=False, additional_attributes=[], published=False, article=None) -> bool:
        """ Create a MISP event. article is what fetch_article returned for link, so it is fetched once for all MISP instances. """
        if link:
            event = MISPEvent()
            # Without a date, MISP uses today
            if published:
                event.date = published
            event.distribution = self.misp_distribution
            event.threat_level_id = self.misp_threat_level_id
            event.analysis = self.misp_analysis_level
            event.info = "{}{}".format(self.misp_scraper_event, title)

            try:
                event = self.misp.add_event(event, pythonify=True)
                if isinstance(event, dict) and "errors" in event:
                    logging.error("MISP {} refused to create event {}: {}".format(self.name, title, event["errors"]))
                    return False
                logging.info("Created MISP event {} on MISP {} for {}".format(event.uuid, self.name, title))

                for tag in self.misp_scraper_tags:
                    self._tag(event.uuid, tag)

                for tag in self.misp_scraper_tags_local:
                    self._tag(event.uuid, tag, local=True)
                    
                for tag in feed_tags:
                    self._tag(event.uuid, tag, local=True)
                    
                self.add_data_collection_source(event.uuid, feed)
                
                if self.add_source_website_as_tag:
                    primary_data_source = self._extract_primary_data_source(link)
                    if primary_data_source:
                        primary_data_source_tag = "{}:primary-data-collection-source:{}".format(self.misp_scraper_tags_prefix, primary_data_source)
                        self._tag(event.uuid, primary_data_source_tag, local=True)
                        
                if self.misp_retentiontime:
                    self._tag(event.uuid, "retention:{}".format(self.misp_retentiontime), local=True)
                #self.misp.tag(event.uuid, "misp-scraper:{}".format(feed), local=True)

                self._add_attribute(event, "Other", "comment", "Blog title", title)
                if feedsource != self.manual_feedsource:
                    self._add_attribute(event, "External analysis", "link", "Feed URL", feedsource, True)
                else:
                    self._add_attribute(event, "Other", "comment", "Feed URL", feedsource)
                # Stored normalised, so the next feed with this article finds the event
                self._add_attribute(event, "External analysis", "link", "Blog URL", normalise_url(link))

                if rawhtml:
                    self._add_attribute(event, "Other", "comment", "Raw HTML", "Submit via raw HTML")

                if len(additional_attributes) > 0:
                    for attr in additional_attributes:
                        self._add_attribute(event, attr["category"], attr["type"], attr["comment"], attr["value"])
                self._add_misp_report(event, link, self.extract_elements, rawhtml, article, title)

                if self.attach_pdf:
                    logging.info("Attach PDF not yet implemented")
                    
                self.cleanup_event(event)

                return event
            except Exception as e:
                logging.error("Failed in trying to create a MISP event {} on MISP {} {}".format(title, self.name, e))
                return False
        else:
            logging.error("Failed in trying to create a MISP event without a link {}".format(title))
            return False


class MispScraperCron():
    def __init__(self) -> None:
        self.feedparser = MispScraperFeedparser()
        self.redis = MispScraperRedis()
        config = MispScraperConfig()
        self.config = config

    def refresh_feed_data(self) -> None:
        """ Update the list of links found in RSS """
        logging.info("Loading feed list from {}".format(self.config.feedlist))
        self.feedparser.load_feeds(self.config.feedlist)
        self.feedparser.get_feeds()
        logging.info("Starting feed parsing")
        self.feedparser.fetch_rss()
        logging.info("Feed parsing completed")

    def push_to_redis(self) -> None:
        """ Push the links to Redis"""
        retries = self.redis.retries()
        if retries:
            logging.info("Publishing {} article(s) to fetch again to Redis".format(len(retries)))
        for message in retries.values():
            self.redis.publish(message)

        urls = self.feedparser.get_urls()
        logging.info("Publishing {} URL(s) to Redis".format(len(urls)))
        for index, el in enumerate(urls, start=1):
            if index % 25 == 0:
                logging.info("Publishing progress: {}/{}".format(index, len(urls)))
            # Already published above
            if self.redis.retry_key(el.get("link", "")) in retries:
                continue
            rawhtml = self.feedparser.fetch_rawhtml(el.get("link", False))
            if rawhtml:
                el["rawhtml"] = rawhtml
            self.redis.publish(el)
        logging.info("Finished publishing to Redis")

    def cleanup_events(self) -> None:
        """ Cleanup old events in each MISP instance """
        for misp_scraper_event in self.redis.misp_scraper_events:
            try:
                self._cleanup_events(misp_scraper_event)
            except Exception as e:
                logging.error("Unable to clean up events on MISP {} {}".format(misp_scraper_event.name, e))

    def _cleanup_events(self, misp_scraper_event) -> None:
        """ Cleanup old events (passed retention date and workflow not complete"""
        if not misp_scraper_event.misp_retentiontime:
            logging.debug("No retention time specified for MISP {}, not cleaning up events".format(misp_scraper_event.name))
            return

        if not misp_scraper_event.misp_scraper_tags_local:
            logging.error("Not cleaning up events on MISP {}, misp_scraper_tags_local is empty".format(misp_scraper_event.name))
            return

        if not misp_scraper_event.connect():
            return

        misp = misp_scraper_event.misp
        # Only events we created ourselves
        scraper_tags = misp.build_complex_query(and_parameters=misp_scraper_event.misp_scraper_tags_local)
        events = misp.search(controller="events", tags=scraper_tags,
                             timestamp=["3650d", misp_scraper_event.misp_retentiontime], metadata=True)
        if not isinstance(events, list):
            logging.error("Unable to search for outdated events on MISP {} {}".format(misp_scraper_event.name, events))
            return

        if len(events) > 0:
            for event in events:
                misp.delete_event(event["Event"]["id"])
                logging.info("Delete outdated event {} - {} on MISP {}".format(event["Event"]["id"], event["Event"]["info"], misp_scraper_event.name))
        else:
            logging.debug("No outdated events found on MISP {} during cron".format(misp_scraper_event.name))


class MispScraperConfig():
    def __init__(self) -> None:

        self.misp_key = misp_key
        self.misp_url = misp_url
        self.misp_verifycert = misp_verifycert
        self.misp_distribution = misp_distribution
        self.misp_threat_level_id = misp_threat_level_id
        self.misp_analysis_level = misp_analysis_level
        self.misp_scraper_event = misp_scraper_event
        self.misp_retentiontime = misp_retentiontime
        self.misp_scraper_tags = misp_scraper_tags
        self.redis_host = redis_host
        self.redis_port = redis_port
        self.redis_password = redis_password
        self.redis_channel = redis_channel
        self.fetch_attempts = getattr(scraper_settings, "fetch_attempts", 4)
        self.redis_scraper_redis_sleep = redis_scraper_redis_sleep
        self.misp_scraper_log = misp_scraper_log
        self.app_name = app_name
        self.manual_feed = manual_feed
        self.manual_feedsource = manual_feedsource
        self.flask_secret_key = flask_secret_key
        self.flask_address = flask_address
        self.flask_port = flask_port
        self.flask_certificate_file = flask_certificate_file
        self.flask_certificate_keyfile = flask_certificate_keyfile
        self.flask_url = flask_url
        self.logging_level = logging_level
        self.feedlist = feedlist
        self.rawhtml_distribution = rawhtml_distribution
        self.rawhtml_sharing_group_id = rawhtml_sharing_group_id
        self.misp_warninglist = misp_warninglist
        self.misp_warninglist_required_strings = misp_warninglist_required_strings
        self.autodelete_when_no_required_strings = autodelete_when_no_required_strings
        self.misp_hard_delete_on_cleanup = misp_hard_delete_on_cleanup
        self.autodelete_when_assumed_errors = autodelete_when_assumed_errors
        self.extract_elements = extract_elements
        self.misp_scraper_tags_local = misp_scraper_tags_local
        self.misp_scraper_tags_prefix = misp_scraper_tags_prefix
        self.attach_pdf = attach_pdf
        self.add_source_website_as_tag = add_source_website_as_tag
        self.own_site_subdomains = self._load_own_site_subdomains()
        self.article_selectors = self._load_article_selectors()
        self.misp_instances = self._load_misp_instances()

    def _load_article_selectors(self) -> dict:
        """ article_selectors of scraper.py, with each selector checked so a typo shows at startup """
        selectors = getattr(scraper_settings, "article_selectors", {})
        if not isinstance(selectors, dict):
            raise ValueError("article_selectors must be a dict of site: CSS selector")
        for site, selector in selectors.items():
            try:
                BeautifulSoup("", "html.parser").select_one(selector)
            except Exception as e:
                raise ValueError("article_selectors has an invalid selector for {}: {}".format(site, e))
        return {site.lower(): selector for site, selector in selectors.items()}

    def _load_own_site_subdomains(self) -> list:
        """ The platforms, such as substack.com, where each subdomain is a publication of its own """
        platforms = getattr(scraper_settings, "own_site_subdomains", ["substack.com", "blogspot.com", "github.io", "wordpress.com"])
        if not isinstance(platforms, list) or not all(isinstance(platform, str) for platform in platforms):
            raise ValueError("own_site_subdomains must be a list of domains")
        return [platform.lower() for platform in platforms]

    def _load_misp_instances(self) -> list:
        """ The MISP instances to write to. Without misp_instances in scraper.py, the one MISP of the top-level settings. """
        defaults = {setting: getattr(self, setting) for setting in MISP_INSTANCE_SETTINGS}
        entries = getattr(scraper_settings, "misp_instances", None)
        if not entries:
            return [dict(defaults, name=urlparse(self.misp_url).hostname or "MISP")]

        if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
            raise ValueError("misp_instances must be a list of dicts")
        instances = []
        for number, entry in enumerate(entries, start=1):
            unknown = sorted(set(entry) - set(MISP_INSTANCE_SETTINGS) - {"name"})
            if unknown:
                raise ValueError("misp_instances entry {} has unknown setting(s) {}".format(number, ", ".join(unknown)))
            missing = [setting for setting in ["misp_url", "misp_key"] if not entry.get(setting)]
            if missing:
                raise ValueError("misp_instances entry {} needs {}".format(number, " and ".join(missing)))
            instance = dict(defaults, **entry)
            instance["name"] = entry.get("name") or urlparse(entry["misp_url"]).hostname or entry["misp_url"]
            instances.append(instance)
        return instances

###############################################
config = MispScraperConfig()
if config.logging_level == "debug":
    logging.basicConfig(filename=config.misp_scraper_log, level=logging.DEBUG, format="%(asctime)s - {} - %(name)-5s - %(message)s".format(config.app_name))
    logging.info("Starting with DEBUG")
else:
    logging.basicConfig(filename=config.misp_scraper_log, level=logging.INFO, format="%(asctime)s - {} - %(name)-5s - %(message)s".format(config.app_name))
    logging.info("Starting with INFO")

logging.getLogger("pymisp").setLevel(logging.CRITICAL)
logging.getLogger("urllib3").setLevel(logging.ERROR)
# Warns about every malformed object in a PDF
logging.getLogger("pypdf").setLevel(logging.ERROR)
urllib3.disable_warnings()

if getattr(scraper_settings, "misp_instances", None) and config.misp_url:
    logging.warning("misp_instances is set, so misp_url and misp_key are not used")

app = Flask(__name__)
app.config['SECRET_KEY'] = config.flask_secret_key


@app.route('/', methods=['POST', 'GET'])
def index():
    feed_title = config.manual_feed
    feed = config.manual_feedsource

    redis = MispScraperRedis()

    if request.method == 'POST':
        title = request.form['title']
        link = request.form['link']
        rawhtml = request.form['rawhtml']

        try:
            if not rawhtml and not link:
                flash("A link is required!", "alert")
            else:
                additional_attributes = [{'category': 'Other', 'type': 'comment', 'comment': 'Remote IP', 'value': '{}'.format(request.remote_addr)}]
                try:
                    redis.publish({
                        "link": link,
                        "title": title,
                        "feed_title": feed_title,
                        "feed": feed,
                        "rawhtml": rawhtml,
                        "feed_tags": "",
                        "additional_attributes": additional_attributes
                            })
                    flash("Manual submit to queue {} {}".format(title, link), "info")
                    logging.info("Manual submit to queue {} {}".format(title, link))
                except Exception as e:
                    flash("Failed to submit to queue {} {}".format(title, link), "alert")
                    logging.error("Failed to submit to queue {} {} {}".format(title, link, e))

            return redirect(url_for("index"))
        except Exception as e:
            flash("Error when processing POST request from {}".format(request.remote_addr), "alert")
            logging.error("Error when processing POST request from {} {}".format(request.remote_addr, e))

    misp_links = [(instance["name"], instance["misp_url"]) for instance in config.misp_instances]
    return render_template('add-url.html', app_title=config.app_name, misp_links=misp_links, manual_feed=feed_title, manual_feedsource=feed)


if __name__ == "__main__":
    if sys.argv[1] == "cron":
        c = MispScraperCron()
        logging.info("Starting cron")
        c.cleanup_events()
        c.refresh_feed_data()
        c.push_to_redis()
        logging.info("Finished cron")
    elif sys.argv[1] == "subscribe":
        r = MispScraperRedis()
        while True:
            r.subscribe()
    elif sys.argv[1] == "flask":
        logging.info("")
        if config.flask_certificate_file and  config.flask_certificate_keyfile:
            app.run(host=config.flask_address, port=config.flask_port, debug=True, ssl_context=(config.flask_certificate_file, config.flask_certificate_keyfile))
        else:
            app.run(host=config.flask_address, port=config.flask_port, debug=True)

