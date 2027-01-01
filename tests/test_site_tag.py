""" The site in the primary-data-collection-source tag. Run with: python -m unittest discover tests """
import unittest
from unittest import mock

from test_dedup import ms


class TestSiteTag(unittest.TestCase):
    def site(self, host) -> str:
        creator = ms.MispScraperEvent(ms.MispScraperConfig().misp_instances[0])
        return creator._extract_primary_data_source("https://{}/p/article".format(host))

    def assert_sites(self, sites) -> None:
        for host, site in sites.items():
            with self.subTest(host=host):
                self.assertEqual(self.site(host), site)

    def test_subdomain_of_platform(self) -> None:
        self.assert_sites({
            "netaskari.substack.com": "netaskari.substack.com",
            "example.blogspot.com": "example.blogspot.com",
            "example.github.io": "example.github.io",
            "example.wordpress.com": "example.wordpress.com",
            "Netaskari.Substack.com:443": "netaskari.substack.com",
            "netaskari.substack.com.": "netaskari.substack.com",
        })

    def test_deeper_subdomain(self) -> None:
        self.assert_sites({"a.b.substack.com": "b.substack.com", "www.netaskari.substack.com": "netaskari.substack.com"})

    def test_platform_itself(self) -> None:
        self.assert_sites({"substack.com": "substack.com", "www.substack.com": "substack.com", "substack.com.": "substack.com"})

    def test_same_letters_is_not_the_platform(self) -> None:
        self.assert_sites({"notsubstack.com": "notsubstack.com", "blog.notsubstack.com": "notsubstack.com",
                           "substack.com.example.org": "example.org"})

    def test_ordinary_site(self) -> None:
        self.assert_sites({"www.bleepingcomputer.com": "bleepingcomputer.com", "thehackernews.com": "thehackernews.com"})

    def test_ip_address(self) -> None:
        self.assert_sites({"192.0.2.10": "direct-ip", "192.0.2.10:8080": "direct-ip"})

    def test_platform_with_three_parts(self) -> None:
        with mock.patch.object(ms.scraper_settings, "own_site_subdomains", ["Blogs.Example.com"]):
            self.assert_sites({"alice.blogs.example.com": "alice.blogs.example.com", "www.blogs.example.com": "blogs.example.com",
                               "www.example.com": "example.com", "netaskari.substack.com": "substack.com"})

    def test_link_without_host(self) -> None:
        self.assertFalse(self.site(""))

    def test_invalid_setting(self) -> None:
        for value in ["substack.com", None, [None]]:
            with self.subTest(value=value), mock.patch.object(ms.scraper_settings, "own_site_subdomains", value):
                with self.assertRaisesRegex(ValueError, "own_site_subdomains"):
                    ms.MispScraperConfig()

    def test_empty_setting(self) -> None:
        with mock.patch.object(ms.scraper_settings, "own_site_subdomains", []):
            self.assert_sites({
                "netaskari.substack.com": "substack.com",
                "a.b.substack.com": "substack.com",
                "www.bleepingcomputer.com": "bleepingcomputer.com",
                "192.0.2.10": "direct-ip",
            })

    def test_old_config_without_own_site_subdomains(self) -> None:
        with mock.patch.object(ms.scraper_settings, "own_site_subdomains"):
            del ms.scraper_settings.own_site_subdomains
            self.assertEqual(ms.MispScraperConfig().own_site_subdomains,
                             ["substack.com", "blogspot.com", "github.io", "wordpress.com"])
            self.assert_sites({"netaskari.substack.com": "netaskari.substack.com"})


if __name__ == "__main__":
    unittest.main()
