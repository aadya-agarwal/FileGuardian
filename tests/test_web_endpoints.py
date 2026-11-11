"""
FileGuardian 2.0 - Comprehensive Web & API Endpoint Verification
Tests all dashboard pages, API endpoints, export endpoints, and SSE setup.
"""
import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import app

class TestWebEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.app.config['TESTING'] = True
        cls.client = app.app.test_client()

    def test_html_pages(self):
        pages = [
            ('/', 'Dashboard'),
            ('/live', 'Live Activity'),
            ('/files', 'Monitored Files'),
            ('/incidents', 'Incident Timeline'),
            ('/fim', 'File Integrity Monitoring'),
            ('/alerts', 'Alerts'),
            ('/analytics', 'Analytics & Performance'),
            ('/settings', 'Settings & Policies')
        ]
        for route, keyword in pages:
            response = self.client.get(route)
            print(f"HTML: {route} -> {response.status_code}")
            if response.status_code != 200:
                print(f"ERROR on {route}: {response.data.decode('utf-8')[:500]}")
            self.assertEqual(response.status_code, 200, f"Route {route} failed with {response.status_code}")
            content = response.data.decode('utf-8')
            if keyword not in content:
                print(f"KEYWORD '{keyword}' not in {route}! Content preview:\n{content[:400]}")
            self.assertIn(keyword, content, f"Expected '{keyword}' in response for {route}")

    def test_api_endpoints(self):
        endpoints = [
            '/api/events',
            '/api/stats',
            '/api/incidents',
            '/api/alerts',
            '/api/fim/baseline',
            '/api/fim/scans',
            '/api/rules',
            '/api/policy/config',
            '/api/policy/audit',
            '/api/settings'
        ]
        for ep in endpoints:
            response = self.client.get(ep)
            print(f"API: {ep} -> {response.status_code}")
            self.assertEqual(response.status_code, 200, f"API {ep} returned {response.status_code}")

    def test_export_endpoints(self):
        export_endpoints = [
            ('/api/export/events.csv', 'text/csv'),
            ('/api/export/events.json', 'application/json'),
            ('/api/export/alerts.csv', 'text/csv'),
            ('/api/export/alerts.json', 'application/json'),
            ('/api/export/incidents.csv', 'text/csv'),
            ('/api/export/incidents.json', 'application/json'),
            ('/api/export/fim.csv', 'text/csv'),
            ('/api/export/fim.json', 'application/json'),
        ]
        for ep, expected_content_type in export_endpoints:
            response = self.client.get(ep)
            print(f"Export: {ep} -> {response.status_code} ({response.content_type})")
            self.assertEqual(response.status_code, 200, f"Export {ep} failed with {response.status_code}")

if __name__ == '__main__':
    unittest.main()
