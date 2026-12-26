import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit import (
    CheckResult,
    calculate_score,
    check_ssh_directory,
    find_world_writable,
    generate_markdown_report,
    generate_svg_summary,
    parse_ss_listening,
    parse_sshd_config,
)


class AuditUnitTests(unittest.TestCase):
    def test_ssh_directory_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(mode=0o755)
            os.chmod(ssh_dir, 0o755)

            key = ssh_dir / "id_ed25519"
            key.write_text("dummy", encoding="utf-8")
            os.chmod(key, 0o644)

            res = check_ssh_directory(home)
            statuses = {r.name: r.status for r in res}
            self.assertEqual(statuses["Права на каталог ~/.ssh"], "FAIL")
            self.assertEqual(statuses["Права на приватные SSH-ключи"], "FAIL")

            os.chmod(ssh_dir, 0o700)
            os.chmod(key, 0o600)
            res_ok = check_ssh_directory(home)
            statuses_ok = {r.name: r.status for r in res_ok}
            self.assertEqual(statuses_ok["Права на каталог ~/.ssh"], "OK")
            self.assertEqual(statuses_ok["Права на приватные SSH-ключи"], "OK")

    def test_find_world_writable(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            safe_file = base / "normal.txt"
            bad_file = base / "open.txt"
            safe_file.write_text("ok", encoding="utf-8")
            bad_file.write_text("bad", encoding="utf-8")
            os.chmod(safe_file, 0o644)
            os.chmod(bad_file, 0o777)

            found = find_world_writable(base)
            self.assertEqual(found, [str(bad_file)])

    def test_parse_ss_listening(self):
        sample = (
            "tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
            "tcp   LISTEN 0 4096 127.0.0.1:1080 0.0.0.0:*\n"
            "tcp   LISTEN 0 128 [::]:80 [::]:*\n"
            "tcp   LISTEN 0 128 [::1]:5432 [::]:*\n"
        )
        exposed, local_only = parse_ss_listening(sample)
        self.assertEqual(exposed, ["0.0.0.0:22", ":::80"])
        self.assertEqual(local_only, ["127.0.0.1:1080", "::1:5432"])

    def test_parse_sshd_config(self):
        cfg_text = (
            "# comment\n"
            "PermitRootLogin no\n"
            "PasswordAuthentication yes\n"
            "Match User deploy\n"
            "  PasswordAuthentication no\n"
        )
        cfg = parse_sshd_config(cfg_text)
        self.assertEqual(cfg["permitrootlogin"], "no")
        self.assertEqual(cfg["passwordauthentication"], "yes")

    def test_score_and_reports(self):
        results = [
            CheckResult("Файловая система", "Проверка 1", "OK", "ok"),
            CheckResult("Сеть", "Проверка 2", "WARN", "warn", "fix"),
            CheckResult("Система", "ОС", "INFO", "Linux"),
        ]
        score = calculate_score(results)
        self.assertEqual(score, 75)

        md = generate_markdown_report(results, score, "test-host", "2026-12-26")
        self.assertIn("75 / 100", md)

        svg = generate_svg_summary(results, score, "test-host", "2026-12-26")
        self.assertIn("<svg", svg)
        self.assertIn("75 / 100", svg)


if __name__ == "__main__":
    unittest.main()
