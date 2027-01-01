""" Every article goes to each MISP in misp_instances, or to the one MISP of an older scraper.py. Run with: python -m unittest discover tests """
import json
import unittest
from unittest import mock

from test_dedup import ARTICLE, FEED_URL, TAGS_LOCAL, FakeMisp, ms
from test_pdf import fetched

INTERNAL = {"name": "internal", "misp_url": "https://misp.internal", "misp_key": "key-internal"}
COMMUNITY = {"name": "community", "misp_url": "https://misp.community", "misp_key": "key-community",
             "misp_distribution": 0, "misp_scraper_tags": ["tlp:amber"], "misp_retentiontime": "30d"}


def instances_config(*entries):
    """ scraper.py with misp_instances set """
    return mock.patch.object(ms.scraper_settings, "misp_instances", list(entries), create=True)


class TestLoadInstances(unittest.TestCase):
    def test_without_misp_instances(self) -> None:
        # The default configuration, as an older scraper.py
        self.assertFalse(hasattr(ms.scraper_settings, "misp_instances"))

        instances = ms.MispScraperConfig().misp_instances

        self.assertEqual(len(instances), 1)
        self.assertEqual(instances[0]["name"], "misp.example")
        self.assertEqual(instances[0]["misp_url"], "https://misp.example")
        self.assertEqual(instances[0]["misp_scraper_tags_local"], TAGS_LOCAL)
        self.assertEqual(instances[0]["misp_distribution"], ms.scraper_settings.misp_distribution)

    def test_empty_misp_instances(self) -> None:
        with instances_config():
            self.assertEqual(ms.MispScraperConfig().misp_instances[0]["misp_url"], "https://misp.example")

    def test_settings_left_out_come_from_top_level(self) -> None:
        with instances_config(INTERNAL, COMMUNITY):
            internal, community = ms.MispScraperConfig().misp_instances

        self.assertEqual(internal["misp_distribution"], ms.scraper_settings.misp_distribution)
        self.assertEqual(internal["misp_scraper_tags"], ms.scraper_settings.misp_scraper_tags)
        self.assertEqual(community["misp_distribution"], 0)
        self.assertEqual(community["misp_scraper_tags"], ["tlp:amber"])
        self.assertEqual(community["misp_retentiontime"], "30d")
        self.assertEqual(community["misp_scraper_tags_local"], TAGS_LOCAL)
        self.assertEqual(community["misp_key"], "key-community")

    def test_name_defaults_to_host(self) -> None:
        for misp_url in ["https://misp.internal/", "misp.internal"]:
            with self.subTest(misp_url=misp_url), instances_config({"misp_url": misp_url, "misp_key": "k"}):
                self.assertEqual(ms.MispScraperConfig().misp_instances[0]["name"], "misp.internal")

    def test_invalid(self) -> None:
        for entries, error in [
            ([dict(INTERNAL, misp_warninglst=3)], "unknown setting(s) misp_warninglst"),
            # Not a setting of one MISP
            ([dict(INTERNAL, misp_scraper_log="/tmp/scraper.log")], "unknown setting(s) misp_scraper_log"),
            ([{"name": "internal", "misp_url": "https://misp.internal"}], "needs misp_key"),
            ([{"name": "internal", "misp_url": "", "misp_key": ""}], "needs misp_url and misp_key"),
            ([INTERNAL, "https://misp.community"], "list of dicts"),
        ]:
            with self.subTest(error=error), instances_config(*entries), self.assertRaises(ValueError) as raised:
                ms.MispScraperConfig()
            self.assertIn(error, str(raised.exception))

        with mock.patch.object(ms.scraper_settings, "misp_instances", INTERNAL, create=True), self.assertRaises(ValueError):
            ms.MispScraperConfig()


class TestConnect(unittest.TestCase):
    """ With the real PyMISP, so its errors are the ones connect() expects """
    def misp_scraper_event(self, misp_url) -> ms.MispScraperEvent:
        return ms.MispScraperEvent(dict(ms.MispScraperConfig().misp_instances[0], name="internal", misp_url=misp_url, misp_key="k"))

    def test_no_url(self) -> None:
        with self.assertLogs(level="ERROR") as logs:
            self.assertFalse(self.misp_scraper_event("").connect())
        self.assertIn("MISP internal", logs.output[0])

    def test_misp_down(self) -> None:
        misp_scraper_event = self.misp_scraper_event("https://127.0.0.1:1")

        with self.assertLogs(level="ERROR"):
            self.assertFalse(misp_scraper_event.connect())
        self.assertIsNone(misp_scraper_event.misp)


class InstancesTestCase(unittest.TestCase):
    """ Two MISP instances, each with its own fake MISP """
    def setUp(self) -> None:
        self.addCleanup(mock.patch.stopall)
        instances_config(INTERNAL, COMMUNITY).start()
        self.fakes = {"https://misp.internal": FakeMisp(), "https://misp.community": FakeMisp()}
        self.internal = self.fakes["https://misp.internal"]
        self.community = self.fakes["https://misp.community"]
        self.pymisp = mock.patch.object(ms, "PyMISP", side_effect=lambda url, key, ssl, **kwargs: self.fakes[url].misp).start()
        self.cf_get = mock.patch.object(ms.cf_requests, "get").start()
        mock.patch.object(ms.requests, "post").start()

        with mock.patch.object(ms.redis, "Redis"):
            self.subscriber = ms.MispScraperRedis()
        self.subscriber.scraper_redis_sleep = 0
        self.create_events = [mock.patch.object(e, "create_event").start() for e in self.subscriber.misp_scraper_events]

    def down(self, down_url) -> None:
        """ PyMISP cannot connect to the MISP at down_url """
        def connect(url, key, ssl, **kwargs):
            if url == down_url:
                raise ms.PyMISPError("Unable to connect to MISP")
            return self.fakes[url].misp
        self.pymisp.side_effect = connect

    def cron(self) -> ms.MispScraperCron:
        with mock.patch.object(ms.redis, "Redis"):
            return ms.MispScraperCron()

    def receive(self, *messages) -> None:
        pubsub = self.subscriber.redis.pubsub.return_value
        pubsub.listen.return_value = [{"type": "message", "data": json.dumps(m)} for m in messages]
        self.subscriber.subscribe()

    def message(self, link=ARTICLE, rawhtml=False) -> dict:
        return {"link": link, "feed_title": "HackerNews", "feed": FEED_URL, "title": "Dahua", "feed_tags": [], "rawhtml": rawhtml}


class TestSubscriber(InstancesTestCase):
    def test_event_in_each_misp(self) -> None:
        self.assertEqual([e.name for e in self.subscriber.misp_scraper_events], ["internal", "community"])

        self.receive(self.message(rawhtml="<p>Dahua</p>"))

        for create_event in self.create_events:
            create_event.assert_called_once()
            self.assertEqual(create_event.call_args.args[3], ARTICLE)

    def test_article_fetched_once(self) -> None:
        self.cf_get.return_value = fetched(b"<html><p>Dahua</p></html>", "text/html")

        self.receive(self.message())

        self.cf_get.assert_called_once()
        for create_event in self.create_events:
            self.assertEqual(create_event.call_args.args[-1], {"rawhtml": "<html><p>Dahua</p></html>"})

    def test_already_in_one_misp(self) -> None:
        self.internal.add_event("uuid-727", ARTICLE)

        self.receive(self.message(rawhtml="<p>Dahua</p>"))

        self.create_events[0].assert_not_called()
        self.internal.misp.tag.assert_called_once_with("uuid-727", "scraper:data-collection-source:HackerNews", local=True)
        self.create_events[1].assert_called_once()
        self.community.misp.tag.assert_not_called()

    def test_misp_down(self) -> None:
        self.down("https://misp.internal")

        with self.assertLogs(level="ERROR") as logs:
            self.receive(self.message(rawhtml="<p>Dahua</p>"), self.message(ARTICLE + "?id=2", rawhtml="<p>Dahua</p>"))

        self.create_events[0].assert_not_called()
        self.assertEqual(self.create_events[1].call_count, 2)
        # Once per message, not once more for skipping it
        self.assertEqual(len(logs.output), 2)
        self.assertTrue(all("ERROR" in line and "MISP internal" in line for line in logs.output))

    def test_connect_timeout(self) -> None:
        self.receive(self.message(rawhtml="<p>Dahua</p>"))

        self.pymisp.assert_any_call("https://misp.internal", "key-internal", ms.scraper_settings.misp_verifycert, timeout=(10, None))

    def test_misp_back_up(self) -> None:
        self.pymisp.side_effect = [ms.PyMISPError("down"), self.community.misp, self.internal.misp]

        with self.assertLogs(level="ERROR"):
            self.receive(self.message(rawhtml="<p>Dahua</p>"), self.message(ARTICLE + "?id=2", rawhtml="<p>Dahua</p>"))

        self.assertEqual(self.create_events[0].call_count, 1)
        self.assertEqual(self.create_events[1].call_count, 2)

    def test_error_in_one_misp(self) -> None:
        self.create_events[0].side_effect = RuntimeError("boom")

        with self.assertLogs(level="ERROR"):
            self.receive(self.message(rawhtml="<p>Dahua</p>"))

        self.create_events[1].assert_called_once()

    def test_manual_submit_to_each_misp(self) -> None:
        self.community.add_manual_event("Scraper: Dahua")

        self.receive({"link": ARTICLE, "feed_title": "Manual", "feed": "Manual", "title": "Dahua", "rawhtml": "<p>Dahua</p>", "feed_tags": ""})

        self.create_events[0].assert_called_once()
        self.create_events[1].assert_not_called()


class TestInstanceSettings(InstancesTestCase):
    def community_event(self, **settings) -> ms.MispScraperEvent:
        """ The community MISP, ready to create event 727 """
        event = ms.MISPEvent()
        event.id = 727
        event.uuid = "uuid-727"
        self.community.misp.add_event.return_value = event
        self.community.misp.add_attribute.return_value = {}
        self.community.misp.add_event_report.return_value = {"EventReport": {"id": 1}}
        community = ms.MispScraperEvent(dict(ms.MispScraperConfig().misp_instances[1], **settings))
        community.connect()
        return community

    def test_create_event_uses_settings_of_its_misp(self) -> None:
        self.community_event().create_event("HackerNews", FEED_URL, "Dahua", ARTICLE, [], "<p>Dahua</p>")

        self.assertEqual(self.community.misp.add_event.call_args.args[0].distribution, 0)
        self.community.misp.tag.assert_any_call("uuid-727", "tlp:amber", local=False)
        self.community.misp.tag.assert_any_call("uuid-727", "retention:30d", local=True)
        self.internal.misp.add_event.assert_not_called()

    def test_tags_prefix_and_extract_elements_of_its_misp(self) -> None:
        community = self.community_event(misp_scraper_tags_prefix="community", extract_elements=True)

        community.create_event("HackerNews", FEED_URL, "Dahua", ARTICLE, [], "<p>Dahua</p>")

        self.community.misp.tag.assert_any_call("uuid-727", "community:data-collection-source:HackerNews", local=True)
        self.community.misp.tag.assert_any_call("uuid-727", "community:primary-data-collection-source:thehackernews.com", local=True)
        self.assertEqual(ms.requests.post.call_args.args[0], "https://misp.community/eventReports/extractAllFromReport/1.json")

    def test_site_tag_of_a_blog_platform(self) -> None:
        link = "https://netaskari.substack.com/p/dahua"

        self.community_event().create_event("HackerNews", FEED_URL, "Dahua", link, [], "<p>Dahua</p>")

        self.community.misp.tag.assert_any_call("uuid-727", "scraper:primary-data-collection-source:netaskari.substack.com", local=True)

    def test_warninglists_of_its_misp(self) -> None:
        community = self.community_event(misp_warninglist=12, misp_warninglist_required_strings=13)
        self.community.misp.get_event_reports.return_value = [{"EventReport": {"id": 1}}]
        self.community.misp.get_event_report.return_value = {"EventReport": {"content": "Dahua"}}

        community.create_event("HackerNews", FEED_URL, "Dahua", ARTICLE, [], "<p>Dahua</p>")

        self.assertEqual([c.args[0] for c in self.community.misp.get_warninglist.call_args_list], [13, 12])

    def test_fetched_article_is_used(self) -> None:
        self.community_event().create_event("HackerNews", FEED_URL, "Dahua", ARTICLE, [], article={"rawhtml": "<p>Dahua</p>"})

        self.cf_get.assert_not_called()
        report = self.community.misp.add_event_report.call_args.args[1]
        self.assertEqual(report.name, "Report from raw HTML {}".format(ARTICLE))
        self.assertEqual(report.content.strip(), "Dahua")
        comments = [a.args[1].comment for a in self.community.misp.add_attribute.call_args_list]
        self.assertNotIn("Raw HTML", comments)

    def test_fetched_article_http_error(self) -> None:
        with self.assertLogs(level="ERROR"):
            self.community_event().create_event("HackerNews", FEED_URL, "Dahua", ARTICLE, [], article={"status": 404})

        self.cf_get.assert_not_called()
        self.community.misp.add_event_report.assert_not_called()
        self.community.misp.tag.assert_any_call("uuid-727", "misp-scraper:HTTP=404", local=False)

    def test_article_not_fetched_imports_from_url(self) -> None:
        ms.requests.post.return_value.json.return_value = {"EventReport": {"id": 1, "content": "Dahua"}}

        self.community_event().create_event("HackerNews", FEED_URL, "Dahua", ARTICLE, [], article={})

        self.cf_get.assert_not_called()
        self.assertEqual(ms.requests.post.call_args.args[0], "https://misp.community/eventReports/importReportFromUrl/727.json")

    def test_cleanup_in_each_misp(self) -> None:
        for fake in self.fakes.values():
            fake.misp.search.side_effect = None
            fake.misp.search.return_value = [{"Event": {"id": 1, "info": "Scraper: old"}}]

        self.cron().cleanup_events()

        self.assertEqual(self.internal.misp.search.call_args.kwargs["timestamp"], ["3650d", ms.scraper_settings.misp_retentiontime])
        self.assertEqual(self.community.misp.search.call_args.kwargs["timestamp"], ["3650d", "30d"])
        self.internal.misp.delete_event.assert_called_once_with(1)
        self.community.misp.delete_event.assert_called_once_with(1)

    def test_cleanup_continues_when_misp_down(self) -> None:
        self.community.misp.search.side_effect = None
        self.community.misp.search.return_value = []
        self.down("https://misp.internal")

        with self.assertLogs(level="ERROR"):
            self.cron().cleanup_events()

        self.community.misp.search.assert_called_once()


class TestFlask(InstancesTestCase):
    def links(self) -> list:
        with mock.patch.object(ms.redis, "Redis"):
            html = ms.app.test_client().get("/").get_data(as_text=True)
        return [line.strip() for line in html.splitlines() if "Go to" in line]

    def test_one_misp(self) -> None:
        self.assertEqual(self.links(), ['<a href="https://misp.example" target="_blank">Go to MISP</a>'])

    def test_link_to_each_misp(self) -> None:
        with mock.patch.object(ms.config, "misp_instances", ms.MispScraperConfig().misp_instances):
            self.assertEqual(self.links(), ['<a href="https://misp.internal" target="_blank">Go to internal</a>',
                                            '<a href="https://misp.community" target="_blank">Go to community</a>'])


if __name__ == "__main__":
    unittest.main()
