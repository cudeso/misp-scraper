""" The report from raw HTML has the article, not the menus, share buttons, related posts and comments of the page.
    Run with: python -m unittest discover tests """
import unittest
from unittest import mock

from test_dedup import ms

TITLE = "Attackers Exploit IIS Flaw to Steal Machine Keys"
BODY = ["Attackers are exploiting a flaw in IIS to read the machine keys of ASP.NET applications on unpatched servers.",
        "The researchers saw the first attempts two days after the advisory, from a small set of hosting providers.",
        "With the keys, the attackers sign their own ViewState payloads and run code in the worker process of the site.",
        "Administrators should patch, rotate the machine keys and look for unknown files in the web root of the site."]
NAV = "<nav><a href='/'>Home</a><a href='/news'>News</a><a href='/webinars'>Webinars</a></nav>"
SHARE = "<div class='share-buttons'><a>Share on X</a><a>Share on LinkedIn</a><a>Share on Facebook</a></div>"
RELATED = "<div class='related-posts'><h3>Related Posts</h3>" + "".join(
    "<p><a>Another story about an unrelated breach number {} at some company</a></p>".format(n) for n in range(6)) + "</div>"
COMMENTS = "<div id='comments'><h3>3 comments</h3>" + "".join(
    "<p>Reader {} thinks the vendor should have known about this much earlier.</p>".format(n) for n in range(3)) + "</div>"
FOOTER = "<footer><p>Copyright 2026 Example News. All rights reserved.</p></footer>"


def paragraphs(body=BODY) -> str:
    return "".join("<p>{}</p>".format(text) for text in body)


def page(content, head_title=TITLE + " - Example News") -> str:
    return "<html><head><title>{}</title></head><body>{}</body></html>".format(head_title, content)


class ClutterTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.creator = ms.MispScraperEvent(ms.MispScraperConfig().misp_instances[0])
        self.creator.article_selectors = {}

    def convert(self, html, link="https://www.example.com/news/iis-flaw", title=TITLE) -> str:
        return self.creator._convert_raw_html(html, link, title)

    def assertArticle(self, report) -> None:
        self.assertIn("# " + TITLE, report)
        for text in BODY:
            self.assertIn(text, report)


class TestPages(ClutterTestCase):
    def test_article_without_clutter(self):
        html = page("<header><a>Example News</a>{}</header>".format(NAV) +
                    "<article><h1>{}</h1>{}{}{}{}</article>".format(TITLE, SHARE, paragraphs(), RELATED, COMMENTS) +
                    "<aside><h3>Popular</h3><p>Ten tips for safer passwords this holiday season and beyond</p></aside>" + FOOTER)
        report = self.convert(html)
        self.assertArticle(report)
        for clutter in ["Share on", "Related Posts", "unrelated breach", "Reader", "Webinars", "Popular", "Copyright"]:
            self.assertNotIn(clutter, report)

    def test_title_in_header_of_article_is_kept(self):
        html = page("<article><header><h1>{}</h1></header>{}</article>".format(TITLE, paragraphs()))
        self.assertArticle(self.convert(html))

    def test_main_with_article_cards_starts_at_title(self):
        cards = "".join("<article class='card'><a>Card story {} about a botnet takedown</a></article>".format(n) for n in range(4))
        html = page("<main><p>Home / News / Vulnerabilities</p><p>Trending: botnets, IIS, ransomware</p>"
                    "<h1>{}</h1>{}<h3>You may also like</h3>{}</main>".format(TITLE, paragraphs(), cards))
        report = self.convert(html)
        self.assertTrue(report.startswith("# " + TITLE))
        self.assertArticle(report)
        self.assertNotIn("Card story", report)

    def test_article_body(self):
        html = page("<div><h1>{}</h1><div itemprop='articleBody'>{}</div><p>Newsletter: get the news first, every day.</p>"
                    "</div>".format(TITLE, paragraphs()))
        report = self.convert(html)
        for text in BODY:
            self.assertIn(text, report)
        self.assertNotIn("Newsletter", report)

    def test_title_heading_outside_the_article_is_found_by_title(self):
        html = page("<h1>Example News</h1><div><h1>{}</h1>{}</div>{}".format(TITLE, paragraphs(), RELATED))
        self.assertEqual(ms.find_title_heading(ms.BeautifulSoup(html, "html.parser"), TITLE + " | Example").get_text(), TITLE)
        self.assertNotIn("Related Posts", self.convert(html))

    def test_wordpress_classes_of_the_article(self):
        """ A post class like tag-newsletter is not clutter: the post is most of the page """
        html = page("<h1>{}</h1><article class='post type-post category-vulnerabilities tag-newsletter tag-comments'>{}{}</article>"
                    "<article class='card'><a>Card story about a botnet takedown</a></article>".format(TITLE, paragraphs(), SHARE))
        report = self.convert(html)
        self.assertArticle(report)
        # Not the whole page because the rules removed the post
        self.assertNotIn("Share on", report)

    def test_wrapper_with_sidebar_class(self):
        """ As on Hackread: the wrapper of the whole content has class cs-sidebar-enabled """
        html = page("<div class='cs-site-content cs-sidebar-enabled'><div><h1>{}</h1>{}</div>"
                    "<div class='cs-sidebar'><p>Latest posts from the last week of news</p></div></div>".format(TITLE, paragraphs()))
        report = self.convert(html)
        self.assertArticle(report)
        self.assertNotIn("Latest posts", report)

    def test_page_in_one_form(self):
        """ As on ASP.NET sites """
        html = page("<form id='aspnetForm' method='post'>{}<div><h1>{}</h1>{}</div>{}{}</form>".format(NAV, TITLE, paragraphs(), SHARE, FOOTER))
        report = self.convert(html)
        self.assertArticle(report)
        self.assertNotIn("Share on", report)

    def test_page_in_one_form_without_title_heading(self):
        html = page("<form id='aspnetForm' method='post'><div class='content'>{}{}</div></form>".format(paragraphs(), SHARE))
        report = self.convert(html, title="")
        for text in BODY:
            self.assertIn(text, report)
        self.assertNotIn("Share on", report)

    def test_whole_page_when_the_rules_do_not_fit(self):
        """ The <article> only has the title and intro, the rest of the text is after it """
        intro = "<p>{}</p>".format("This is the intro of the story, it is shown above the article on the front page. " * 3)
        html = page("<article><h1>{}</h1>{}</article><div class='text'>{}</div>".format(TITLE, intro, paragraphs(BODY * 5)))
        report = self.convert(html)
        for text in BODY:
            self.assertIn(text, report)

    def test_no_raw_html(self):
        self.assertFalse(self.creator._convert_raw_html(""))


class TestTrim(ClutterTestCase):
    def test_share_prices_is_not_a_marker(self):
        body = BODY + ["Share prices of the vendor fell eight percent after the advisory."]
        report = self.convert(page("<article><h1>{}</h1>{}<p>Subscribe to our newsletter</p><p>Old story</p></article>"
                                   .format(TITLE, paragraphs(body))))
        self.assertIn("Share prices of the vendor fell", report)
        self.assertNotIn("Subscribe", report)
        self.assertNotIn("Old story", report)

    def test_title_that_looks_like_a_marker(self):
        title = "⚡ Weekly Recap: IIS Exploits, Botnet Takedown and More"
        html = page("<main><p>Menu</p><h1>{}</h1>{}<h2>Weekly Recap archive</h2><p>Older recaps</p></main>".format(title, paragraphs()), title)
        report = self.convert(html, title=title)
        self.assertTrue(report.startswith("# " + title))
        for text in BODY:
            self.assertIn(text, report)
        self.assertNotIn("Older recaps", report)

    def test_marker_above_the_article(self):
        html = page("<article><h1>{}</h1><p>Share this:</p>{}<p>Related: Another IIS flaw fixed in March</p>{}</article>"
                    .format(TITLE, paragraphs(BODY[:2]), paragraphs(BODY[2:])))
        report = self.convert(html)
        self.assertArticle(report)
        self.assertNotIn("Share this", report)
        self.assertNotIn("Another IIS flaw", report)

    def test_no_cut_that_leaves_too_little(self):
        """ A marker early in a long article """
        text = "# {}\n\n{}\n\nTags: iis\n\n{}".format(TITLE, "\n\n".join(BODY), "\n\n".join(BODY * 6))
        self.assertEqual(ms.trim_report(text, TITLE, False), text)


class TestArticleSelectors(ClutterTestCase):
    POSTING = ("<div class='posting'><h1>{}</h1><div class='posting_content'>{}</div></div>"
               "<div class='posting reply'><p>Anoniem: patch your servers, people.</p></div>".format(TITLE, paragraphs()))
    SIDEBAR = "<div class='block'>" + paragraphs(["Advertentie for a training on cyber leadership, sign up now."] * 40) + "</div>"

    def test_selector_of_the_site(self):
        self.creator.article_selectors = {"security.nl": "div.posting:has(h1)"}
        report = self.convert(page(self.POSTING + self.SIDEBAR), "https://www.security.nl/posting/965807/Politie")
        self.assertIn("# " + TITLE, report)
        for text in BODY:
            self.assertIn(text, report)
        self.assertNotIn("Anoniem", report)
        self.assertNotIn("Advertentie", report)

    def test_selector_of_another_site(self):
        self.creator.article_selectors = {"security.nl": "div.posting:has(h1)"}
        self.assertIsNone(self.creator._article_selector("https://notsecurity.nl/posting/1"))
        self.assertIsNone(self.creator._article_selector("https://"))
        self.assertEqual(self.creator._article_selector("https://security.nl/posting/1"), "div.posting:has(h1)")

    def test_selector_that_matches_nothing(self):
        self.creator.article_selectors = {"example.com": "div.does-not-exist"}
        self.assertArticle(self.convert(page("<article><h1>{}</h1>{}</article>".format(TITLE, paragraphs()))))

    def test_old_config_without_article_selectors(self):
        with mock.patch.object(ms.scraper_settings, "article_selectors", create=True):
            del ms.scraper_settings.article_selectors
            self.assertEqual(ms.MispScraperConfig().article_selectors, {})

    def test_site_is_case_insensitive(self):
        with mock.patch.object(ms.scraper_settings, "article_selectors", {"Security.NL": "div.posting"}, create=True):
            self.assertEqual(ms.MispScraperConfig().article_selectors, {"security.nl": "div.posting"})

    def test_invalid_selector(self):
        with mock.patch.object(ms.scraper_settings, "article_selectors", {"security.nl": "div.posting:has("}, create=True):
            with self.assertRaisesRegex(ValueError, "security.nl"):
                ms.MispScraperConfig()

    def test_not_a_dict(self):
        with mock.patch.object(ms.scraper_settings, "article_selectors", ["div.posting"], create=True):
            with self.assertRaises(ValueError):
                ms.MispScraperConfig()


if __name__ == "__main__":
    unittest.main()
