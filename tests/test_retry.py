""" An article that could not be fetched because the site was busy is fetched again on the next cron run.
    Run with: python -m unittest discover tests """
import json
import unittest
from unittest import mock

import redis

from test_dedup import ARTICLE, FEED_URL, ms
from test_instances import InstancesTestCase
from test_pdf import fetched


class FakeRedis():
    """ The hash calls of redis, on the mock of the redis connection """
    def __init__(self, connection) -> None:
        self.hashes = {}
        self.ttl = {}
        for name in ["hset", "hget", "hincrby", "expire", "delete", "scan_iter"]:
            getattr(connection, name).side_effect = getattr(self, name)

    def hset(self, key, field, value):
        self.hashes.setdefault(key, {})[field] = str(value)

    def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    def hincrby(self, key, field, amount=1):
        value = int(self.hashes.setdefault(key, {}).get(field, 0)) + amount
        self.hashes[key][field] = str(value)
        return value

    def expire(self, key, seconds):
        self.ttl[key] = seconds

    def delete(self, key):
        self.hashes.pop(key, None)
        self.ttl.pop(key, None)

    def scan_iter(self, match):
        return [key for key in self.hashes if key.startswith(match.rstrip("*"))]


def response(status):
    page = fetched(b"<html><p>Busy</p></html>", "text/html")
    page.status_code = status
    # Set by curl_cffi from the status
    page.ok = status < 400
    return page


class RetryTestCase(InstancesTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = FakeRedis(self.subscriber.redis)
        self.key = self.subscriber.retry_key(ARTICLE)

    def stored(self) -> dict:
        return json.loads(self.store.hashes[self.key]["message"])


class TestSubscriber(RetryTestCase):
    def test_busy_site(self) -> None:
        self.cf_get.return_value = response(429)

        with self.assertLogs(level="WARNING") as logs:
            self.receive(self.message())

        for create_event in self.create_events:
            create_event.assert_not_called()
        self.assertEqual(self.store.hashes[self.key]["attempts"], "1")
        self.assertEqual(self.stored()["link"], ARTICLE)
        self.assertNotIn("rawhtml", self.stored())
        self.assertEqual(self.store.ttl[self.key], ms.RETRY_TTL)
        self.assertIn("WARNING", logs.output[0])
        self.assertIn("HTTP 429, attempt 1 of 4", logs.output[0])

    def test_timeout(self) -> None:
        self.cf_get.side_effect = Exception("Operation timed out after 30000 milliseconds")

        with self.assertLogs(level="WARNING") as logs:
            self.receive(self.message())

        for create_event in self.create_events:
            create_event.assert_not_called()
        self.assertEqual(self.store.hashes[self.key]["attempts"], "1")
        self.assertIn("Operation timed out after 30000 milliseconds, attempt 1 of 4", logs.output[-1])

    def test_not_found_is_final(self) -> None:
        self.cf_get.return_value = response(404)

        self.receive(self.message())

        for create_event in self.create_events:
            self.assertEqual(create_event.call_args.args[-1], {"status": 404})
        self.assertEqual(self.store.hashes, {})

    def test_last_attempt(self) -> None:
        self.store.hset(self.key, "attempts", 3)
        self.cf_get.return_value = response(429)

        self.receive(self.message())

        for create_event in self.create_events:
            self.assertEqual(create_event.call_args.args[-1], {"status": 429})
        self.assertEqual(self.store.hashes, {})

    def test_last_attempt_timeout(self) -> None:
        """ MISP imports the article from the URL, as when it could not be fetched before """
        self.store.hset(self.key, "attempts", 3)
        self.cf_get.side_effect = Exception("timed out")

        with self.assertLogs(level="WARNING"):
            self.receive(self.message())

        for create_event in self.create_events:
            self.assertEqual(create_event.call_args.args[-1], {"error": "timed out"})
        self.assertEqual(self.store.hashes, {})

    def test_fetched_after_retry(self) -> None:
        self.store.hset(self.key, "attempts", 1)
        self.store.hset(self.key, "message", json.dumps(self.message()))
        self.cf_get.return_value = fetched(b"<html><p>Dahua</p></html>", "text/html")

        self.receive(self.message())

        for create_event in self.create_events:
            self.assertEqual(create_event.call_args.args[-1], {"rawhtml": "<html><p>Dahua</p></html>"})
        self.assertEqual(self.store.hashes, {})

    def test_one_attempt(self) -> None:
        self.subscriber.config.fetch_attempts = 1
        self.cf_get.return_value = response(503)

        self.receive(self.message())

        for create_event in self.create_events:
            self.assertEqual(create_event.call_args.args[-1], {"status": 503})
        self.assertEqual(self.store.hashes, {})

    def test_raw_html_is_not_fetched(self) -> None:
        self.receive(self.message(rawhtml="<p>Dahua</p>"))

        self.cf_get.assert_not_called()
        for create_event in self.create_events:
            create_event.assert_called_once()
        self.subscriber.redis.hincrby.assert_not_called()

    def test_already_in_one_misp(self) -> None:
        self.internal.add_event("uuid-727", ARTICLE)
        self.cf_get.return_value = response(429)

        with self.assertLogs(level="WARNING"):
            self.receive(self.message())

        self.internal.misp.tag.assert_called_once_with("uuid-727", "scraper:data-collection-source:HackerNews", local=True)
        self.create_events[1].assert_not_called()
        self.assertIn(self.key, self.store.hashes)

    def test_manual_submit(self) -> None:
        manual = {"link": ARTICLE, "feed_title": "Manual", "feed": "Manual", "title": "Dahua", "rawhtml": "", "feed_tags": ""}
        self.cf_get.return_value = response(429)

        with self.assertLogs(level="WARNING"):
            self.receive(manual)

        for create_event in self.create_events:
            create_event.assert_not_called()
        self.assertEqual(self.stored()["feed"], "Manual")

    def test_redis_error(self) -> None:
        """ Each MISP gets the event as before, and the attempt is not kept for ever """
        self.subscriber.redis.hset.side_effect = redis.ResponseError("OOM command not allowed when used memory > 'maxmemory'")
        self.cf_get.return_value = response(429)

        with self.assertLogs(level="ERROR") as logs:
            self.receive(self.message())

        for create_event in self.create_events:
            self.assertEqual(create_event.call_args.args[-1], {"status": 429})
        self.assertIn("Unable to store {} to fetch it again".format(ARTICLE), logs.output[0])
        self.assertEqual(self.store.ttl[self.key], ms.RETRY_TTL)

    def test_key_is_per_channel_and_article(self) -> None:
        self.assertEqual(self.subscriber.retry_key(ARTICLE + "?utm_source=rss"), self.key)
        self.assertTrue(self.key.startswith("urls:retry:"))
        self.subscriber.channel = "other"
        self.assertNotEqual(self.subscriber.retry_key(ARTICLE), self.key)


class TestCron(RetryTestCase):
    def cron_with_feed(self, *links) -> ms.MispScraperCron:
        cron = self.cron()
        cron.redis.redis = self.subscriber.redis
        cron.feedparser = mock.MagicMock()
        cron.feedparser.get_urls.return_value = [{"link": link, "feed": FEED_URL, "feed_title": "HackerNews"} for link in links]
        cron.feedparser.fetch_rawhtml.return_value = False
        return cron

    def published(self) -> list:
        return [json.loads(c.args[1])["link"] for c in self.subscriber.redis.publish.call_args_list]

    def test_publishes_stored_message_once(self) -> None:
        self.store.hset(self.key, "attempts", 1)
        self.store.hset(self.key, "message", json.dumps(self.message()))
        other = ARTICLE.replace("dahua", "akira")

        self.cron_with_feed(ARTICLE, other).push_to_redis()

        self.assertEqual(self.published(), [ARTICLE, other])
        # Only the subscriber counts the attempts
        self.assertEqual(self.store.hashes[self.key]["attempts"], "1")

    def test_attempts_without_message(self) -> None:
        """ The message could not be stored: the feed still brings the article in """
        self.store.hset(self.key, "attempts", 1)

        self.cron_with_feed(ARTICLE).push_to_redis()

        self.assertEqual(self.published(), [ARTICLE])

    def test_other_channel_not_published(self) -> None:
        self.store.hset("other:retry:abc", "message", json.dumps(self.message()))

        self.cron_with_feed().push_to_redis()

        self.assertEqual(self.published(), [])


class TestConfig(unittest.TestCase):
    def test_old_config_without_fetch_attempts(self) -> None:
        with mock.patch.object(ms.scraper_settings, "fetch_attempts", create=True):
            del ms.scraper_settings.fetch_attempts
            self.assertEqual(ms.MispScraperConfig().fetch_attempts, 4)


if __name__ == "__main__":
    unittest.main()
