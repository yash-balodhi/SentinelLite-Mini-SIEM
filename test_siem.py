import unittest
from detection_engine import detect
from log_parser import parse_line


class ParserTests(unittest.TestCase):
    def test_custom(self):
        e = parse_line('2026-12-23T10:00:01 ip=1.2.3.4 user=admin event=LOGIN status=FAIL details="bad password"')
        self.assertEqual(e['source_ip'], '1.2.3.4')
        self.assertEqual(e['event_type'], 'LOGIN')

    def test_json(self):
        e = parse_line('{"timestamp":"2026-12-23T10:00:00","source_ip":"8.8.8.8","event_type":"HTTP","status":404,"message":"GET /.env"}')
        self.assertEqual(e['log_source'], 'json')
        self.assertEqual(e['status'], '404')

    def test_apache(self):
        e = parse_line('203.0.113.50 - - [23/Dec/2026:10:11:00 +0530] "GET /.env HTTP/1.1" 404 123')
        self.assertEqual(e['event_type'], 'HTTP')
        self.assertEqual(e['source_ip'], '203.0.113.50')


class DetectionTests(unittest.TestCase):
    def test_bruteforce_and_spray(self):
        events = []
        for i, user in enumerate(['admin','root','oracle','test','guest']):
            events.append({'source_ip':'10.0.0.9','event_type':'LOGIN','status':'FAIL','username':user,'details':'failed'})
        names = {a['rule_name'] for a in detect(events)}
        self.assertIn('Brute Force Attempt', names)
        self.assertIn('Password Spraying', names)


if __name__ == '__main__':
    unittest.main()
