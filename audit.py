from __future__ import annotations

import argparse
import html
import json
import os
import platform
import shutil
import socket
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

SKIP_DIRS = {
    ".cache",
    ".local",
    ".npm",
    ".cargo",
    ".rustup",
    "node_modules",
    ".venv",
    "venv",
    ".git",
    ".mozilla",
    ".config",
}

PRIVATE_KEY_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "identity"}


@dataclass
class CheckResult:
    category: str
    name: str
    status: str  # OK | WARN | FAIL | INFO
    details: str
    recommendation: str = ""


def run_cmd(cmd: list[str], timeout: int = 5) -> tuple[int, str, str]:
    env = os.environ.copy()
    env["LANG"] = "C"
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return 127, "", str(exc)


def check_home_permissions(home: Path) -> CheckResult:
    try:
        mode = stat.S_IMODE(os.lstat(home).st_mode)
    except OSError as exc:
        return CheckResult("Файловая система", "Права домашнего каталога", "INFO", f"Не удалось прочитать {home}: {exc}")

    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        return CheckResult(
            "Файловая система",
            "Права домашнего каталога",
            "FAIL",
            f"Каталог {home} доступен для записи группе или другим пользователям ({oct(mode)})",
            f"Ограничьте запись: chmod 750 {home}",
        )
    return CheckResult(
        "Файловая система",
        "Права домашнего каталога",
        "OK",
        f"Права на {home} безопасны ({oct(mode)})",
    )


def _looks_like_private_key(path: Path) -> bool:
    if path.name in PRIVATE_KEY_NAMES:
        return True
    if path.suffix in {".pub", ".old"} or path.name in {"config", "known_hosts", "authorized_keys"}:
        return False
    try:
        chunk = path.read_bytes()[:64]
        return b"PRIVATE KEY" in chunk
    except OSError:
        return False


def check_ssh_directory(home: Path) -> list[CheckResult]:
    ssh_dir = home / ".ssh"
    if not ssh_dir.exists():
        return [CheckResult("Файловая система", "Каталог ~/.ssh", "INFO", "Каталог ~/.ssh отсутствует")]

    results: list[CheckResult] = []
    try:
        dir_mode = stat.S_IMODE(os.lstat(ssh_dir).st_mode)
        if dir_mode & 0o077:
            results.append(
                CheckResult(
                    "Файловая система",
                    "Права на каталог ~/.ssh",
                    "FAIL",
                    f"Каталог {ssh_dir} имеет избыточные права {oct(dir_mode)}",
                    "Установите права 700: chmod 700 ~/.ssh",
                )
            )
        else:
            results.append(
                CheckResult(
                    "Файловая система",
                    "Права на каталог ~/.ssh",
                    "OK",
                    f"Права на {ssh_dir} корректны ({oct(dir_mode)})",
                )
            )
    except OSError as exc:
        results.append(CheckResult("Файловая система", "Права на каталог ~/.ssh", "WARN", f"Ошибка чтения: {exc}"))
        return results

    try:
        entries = sorted(ssh_dir.iterdir())
    except OSError as exc:
        results.append(CheckResult("Файловая система", "Файлы в ~/.ssh", "WARN", f"Нет доступа к содержимому: {exc}"))
        return results

    bad_keys: list[str] = []
    bad_other: list[str] = []
    keys_checked = 0

    for item in entries:
        if item.is_symlink() or not item.is_file():
            continue
        try:
            fmode = stat.S_IMODE(os.lstat(item).st_mode)
        except OSError:
            continue

        if _looks_like_private_key(item):
            keys_checked += 1
            if fmode & 0o077:
                bad_keys.append(f"{item.name} ({oct(fmode)})")
        elif fmode & (stat.S_IWGRP | stat.S_IWOTH):
            bad_other.append(f"{item.name} ({oct(fmode)})")

    if bad_keys:
        results.append(
            CheckResult(
                "Файловая система",
                "Права на приватные SSH-ключи",
                "FAIL",
                f"Ключи доступны другим пользователям: {', '.join(bad_keys)}",
                "Закройте доступ: chmod 600 ~/.ssh/<имя_ключа>",
            )
        )
    elif keys_checked > 0:
        results.append(
            CheckResult(
                "Файловая система",
                "Права на приватные SSH-ключи",
                "OK",
                f"Проверено ключей: {keys_checked}, у всех права не шире 600",
            )
        )

    if bad_other:
        results.append(
            CheckResult(
                "Файловая система",
                "Права на служебные файлы ~/.ssh",
                "WARN",
                f"Файлы открыты на запись группе/остальным: {', '.join(bad_other)}",
                "Установите права 644 или 600",
            )
        )

    return results


def check_system_files() -> list[CheckResult]:
    results: list[CheckResult] = []
    for path_str, forbidden_mask, expected in [
        ("/etc/passwd", stat.S_IWGRP | stat.S_IWOTH, "644"),
        ("/etc/group", stat.S_IWGRP | stat.S_IWOTH, "644"),
        ("/etc/shadow", stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH, "640 или 600"),
    ]:
        p = Path(path_str)
        if not p.exists():
            continue
        try:
            mode = stat.S_IMODE(os.lstat(p).st_mode)
            if mode & forbidden_mask:
                results.append(
                    CheckResult(
                        "Файловая система",
                        f"Права на {path_str}",
                        "FAIL",
                        f"Небезопасные права {oct(mode)} на системном файле",
                        f"Рекомендуемые права: chmod {expected} {path_str}",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        "Файловая система",
                        f"Права на {path_str}",
                        "OK",
                        f"Права корректны ({oct(mode)})",
                    )
                )
        except OSError as exc:
            results.append(CheckResult("Файловая система", f"Права на {path_str}", "INFO", f"Пропущено: {exc}"))
    return results


def find_world_writable(base_dir: Path, max_depth: int = 3, max_files: int = 5000) -> list[str]:
    found: list[str] = []
    checked = 0
    base_parts = len(base_dir.parts)

    for root, dirs, files in os.walk(base_dir, topdown=True, followlinks=False):
        current_depth = len(Path(root).parts) - base_parts
        if current_depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = [
                d
                for d in dirs
                if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d))
            ]

        for name in files:
            full = os.path.join(root, name)
            if os.path.islink(full):
                continue
            try:
                mode = stat.S_IMODE(os.lstat(full).st_mode)
            except OSError:
                continue
            if (mode & stat.S_IWOTH) and not (mode & stat.S_ISVTX):
                found.append(full)
            checked += 1
            if checked >= max_files:
                return found
    return found


def check_world_writable_home(home: Path) -> CheckResult:
    bad_files = find_world_writable(home)
    if bad_files:
        preview = ", ".join(bad_files[:5])
        more = f" и ещё {len(bad_files) - 5}" if len(bad_files) > 5 else ""
        return CheckResult(
            "Файловая система",
            "Поиск файлов с правами o+w (777) в ~",
            "WARN",
            f"Найдено файлов: {len(bad_files)} ({preview}{more})",
            "Снимите право записи для остальных: chmod o-w <файл>",
        )
    return CheckResult(
        "Файловая система",
        "Поиск файлов с правами o+w (777) в ~",
        "OK",
        "Файлы, доступные на запись всем (o+w), в проверяемой глубине не найдены",
    )


def parse_ss_listening(output: str) -> tuple[list[str], list[str]]:
    exposed: list[str] = []
    local_only: list[str] = []

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        state = parts[1].upper()
        if not proto.startswith("tcp") or state != "LISTEN":
            continue
        local_col = parts[4]
        if ":" not in local_col:
            continue
        host, port = local_col.rsplit(":", 1)
        host_clean = host.split("%")[0].strip("[]")
        if host_clean in {"127.0.0.1", "::1"} or host_clean.startswith("127."):
            local_only.append(f"{host_clean}:{port}")
        else:
            exposed.append(f"{host_clean}:{port}")

    return exposed, local_only


def _read_proc_net_tcp() -> tuple[list[str], list[str]]:
    exposed: list[str] = []
    local_only: list[str] = []
    proc_file = Path("/proc/net/tcp")
    if not proc_file.exists():
        return exposed, local_only

    try:
        lines = proc_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
    except OSError:
        return exposed, local_only

    for line in lines:
        cols = line.split()
        if len(cols) < 4 or cols[3] != "0A":
            continue
        hex_ip, hex_port = cols[1].split(":")
        port = int(hex_port, 16)
        raw = bytes.fromhex(hex_ip)
        ip = ".".join(str(b) for b in reversed(raw))
        entry = f"{ip}:{port}"
        if ip.startswith("127."):
            local_only.append(entry)
        else:
            exposed.append(entry)
    return exposed, local_only


def check_listening_ports() -> CheckResult:
    if shutil.which("ss"):
        rc, out, _ = run_cmd(["ss", "-tlnH"])
        if rc == 0:
            exposed, local_only = parse_ss_listening(out)
        else:
            exposed, local_only = _read_proc_net_tcp()
    else:
        exposed, local_only = _read_proc_net_tcp()

    if exposed:
        return CheckResult(
            "Сеть",
            "Открытые TCP-порты (LISTEN)",
            "WARN",
            f"Доступны извне: {', '.join(exposed[:8])}; только локально: {len(local_only)}",
            "Проверьте, нужны ли эти порты на 0.0.0.0/::, и закройте лишние фаерволом",
        )
    return CheckResult(
        "Сеть",
        "Открытые TCP-порты (LISTEN)",
        "OK",
        f"Внешних прослушиваемых портов нет; локальных (loopback): {len(local_only)}",
    )


def check_firewall() -> CheckResult:
    active_fw: list[str] = []

    if shutil.which("systemctl"):
        for service in ("ufw", "firewalld", "nftables"):
            rc, out, _ = run_cmd(["systemctl", "is-active", service])
            if rc == 0 and out.strip() == "active":
                active_fw.append(service)

    if not active_fw and shutil.which("ufw"):
        rc, out, _ = run_cmd(["ufw", "status"])
        if rc == 0 and "Status: active" in out:
            active_fw.append("ufw")

    if active_fw:
        return CheckResult(
            "Сеть",
            "Межсетевой экран (Firewall)",
            "OK",
            f"Активен фаервол: {', '.join(active_fw)}",
        )

    return CheckResult(
        "Сеть",
        "Межсетевой экран (Firewall)",
        "WARN",
        "Активные службы ufw / firewalld / nftables не обнаружены (или недоступны без root)",
        "Проверьте статус фаервола (sudo ufw status) и включите фильтрацию при необходимости",
    )


def parse_sshd_config(text: str) -> dict[str, str]:
    cfg: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key, val = parts[0].lower(), parts[1].strip().lower()
        if key == "match":
            break
        if key not in cfg:
            cfg[key] = val
    return cfg


def check_ssh_server() -> list[CheckResult]:
    sshd_path = Path("/etc/ssh/sshd_config")
    if not sshd_path.exists():
        return [
            CheckResult(
                "SSH и доступ",
                "Конфигурация SSH-сервера",
                "INFO",
                "Файл /etc/ssh/sshd_config не найден (вероятно, OpenSSH-сервер не установлен)",
            )
        ]

    try:
        content = sshd_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return [
            CheckResult(
                "SSH и доступ",
                "Конфигурация SSH-сервера",
                "INFO",
                f"Нет прав чтения {sshd_path}: {exc}. Для полной проверки запустите с sudo.",
            )
        ]

    cfg = parse_sshd_config(content)
    results: list[CheckResult] = []

    root_login = cfg.get("permitrootlogin", "prohibit-password")
    if root_login == "yes":
        results.append(
            CheckResult(
                "SSH и доступ",
                "SSH: PermitRootLogin",
                "FAIL",
                "Разрешен прямой вход под root по SSH (PermitRootLogin yes)",
                "Установите PermitRootLogin no в /etc/ssh/sshd_config",
            )
        )
    else:
        results.append(
            CheckResult(
                "SSH и доступ",
                "SSH: PermitRootLogin",
                "OK",
                f"Прямой вход root по паролю ограничен (PermitRootLogin {root_login})",
            )
        )

    pass_auth = cfg.get("passwordauthentication", "yes")
    if pass_auth == "yes":
        results.append(
            CheckResult(
                "SSH и доступ",
                "SSH: PasswordAuthentication",
                "WARN",
                "Разрешена аутентификация по паролю (PasswordAuthentication yes)",
                "Для серверов рекомендуется вход только по SSH-ключам: PasswordAuthentication no",
            )
        )
    else:
        results.append(
            CheckResult(
                "SSH и доступ",
                "SSH: PasswordAuthentication",
                "OK",
                "Вход по паролю отключен (используются ключи)",
            )
        )

    return results


def check_system_hygiene() -> list[CheckResult]:
    results: list[CheckResult] = []
    os_name = platform.platform()
    results.append(CheckResult("Система", "Версия ОС и ядра", "INFO", os_name))

    apt_stamp = Path("/var/lib/apt/periodic/update-success-stamp")
    if apt_stamp.exists():
        age_days = (datetime.now().timestamp() - apt_stamp.stat().st_mtime) / 86400
        status = "OK" if age_days <= 14 else "WARN"
        rec = "" if status == "OK" else "Выполните обновление списков пакетов: sudo apt update && sudo apt upgrade"
        results.append(
            CheckResult(
                "Система",
                "Актуальность обновлений (APT)",
                status,
                f"Последнее обновление кэша пакетов: {age_days:.1f} дн. назад",
                rec,
            )
        )
    elif shutil.which("pacman"):
        pacman_log = Path("/var/log/pacman.log")
        if pacman_log.exists():
            age_days = (datetime.now().timestamp() - pacman_log.stat().st_mtime) / 86400
            status = "OK" if age_days <= 14 else "WARN"
            rec = "" if status == "OK" else "Выполните обновление системы: sudo pacman -Syu"
            results.append(
                CheckResult(
                    "Система",
                    "Актуальность обновлений (pacman)",
                    status,
                    f"Последняя активность менеджера пакетов: {age_days:.1f} дн. назад",
                    rec,
                )
            )
    return results


def calculate_score(results: list[CheckResult]) -> int:
    weights = {"OK": 1.0, "WARN": 0.5, "FAIL": 0.0}
    scored = [weights[r.status] for r in results if r.status in weights]
    if not scored:
        return 100
    return round(100 * sum(scored) / len(scored))


def generate_markdown_report(results: list[CheckResult], score: int, host: str, timestamp: str) -> str:
    lines = [
        f"# Отчет аудита безопасности Linux ({host})",
        "",
        f"- **Дата проверки:** {timestamp}",
        f"- **Итоговая оценка:** **{score} / 100**",
        "",
        "## Результаты проверок",
        "",
        "| Категория | Проверка | Статус | Детали | Рекомендация |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        rec = r.recommendation or "-"
        det = r.details.replace("|", "\\|")
        lines.append(f"| {r.category} | {r.name} | **{r.status}** | {det} | {rec} |")
    lines.append("")
    return "\n".join(lines)


def generate_svg_summary(results: list[CheckResult], score: int, host: str, timestamp: str) -> str:
    counts = {k: sum(1 for r in results if r.status == k) for k in ("OK", "WARN", "FAIL", "INFO")}
    total = sum(counts.values()) or 1

    if score >= 80:
        score_color = "#2ea043"
    elif score >= 50:
        score_color = "#d29922"
    else:
        score_color = "#cf222e"

    bar_x = 30
    bar_y = 125
    bar_w = 660
    bar_h = 26

    palette = [
        ("OK", "#2ea043"),
        ("WARN", "#d29922"),
        ("FAIL", "#cf222e"),
        ("INFO", "#58a6ff"),
    ]

    segments_svg: list[str] = []
    cur_x = float(bar_x)
    remaining_w = float(bar_w)
    non_zero = [(k, c) for k, c in palette if counts[k] > 0]

    for idx, (key, color) in enumerate(non_zero):
        if idx == len(non_zero) - 1:
            w = remaining_w
        else:
            w = round(bar_w * counts[key] / total, 2)
            remaining_w -= w
        segments_svg.append(
            f'<rect x="{cur_x:.2f}" y="{bar_y}" width="{w:.2f}" height="{bar_h}" fill="{color}"/>'
        )
        cur_x += w

    categories = ["Файловая система", "Сеть", "SSH и доступ", "Система"]
    cat_lines: list[str] = []
    for idx, cat in enumerate(categories):
        cat_res = [r for r in results if r.category == cat]
        ok_n = sum(1 for r in cat_res if r.status == "OK")
        warn_n = sum(1 for r in cat_res if r.status == "WARN")
        fail_n = sum(1 for r in cat_res if r.status == "FAIL")
        y = 205 + idx * 24
        cat_lines.append(
            f'<text x="30" y="{y}" font-size="13" fill="#24292f">{html.escape(cat)}</text>'
            f'<text x="230" y="{y}" font-size="13" fill="#57606a">'
            f'OK: {ok_n}  |  WARN: {warn_n}  |  FAIL: {fail_n}</text>'
        )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="720" height="310" viewBox="0 0 720 310">
  <rect width="720" height="310" rx="10" fill="#ffffff" stroke="#d0d7de" stroke-width="1.5"/>
  <text x="30" y="42" font-family="Arial, sans-serif" font-size="20" font-weight="bold" fill="#1f2328">
    Linux Security Audit Summary
  </text>
  <text x="30" y="66" font-family="Arial, sans-serif" font-size="13" fill="#57606a">
    Host: {html.escape(host)}   |   Date: {html.escape(timestamp)}
  </text>

  <rect x="550" y="22" width="140" height="58" rx="8" fill="{score_color}"/>
  <text x="620" y="46" text-anchor="middle" font-family="Arial, sans-serif" font-size="12" fill="#ffffff">
    SECURITY SCORE
  </text>
  <text x="620" y="70" text-anchor="middle" font-family="Arial, sans-serif" font-size="22" font-weight="bold" fill="#ffffff">
    {score} / 100
  </text>

  <text x="30" y="112" font-family="Arial, sans-serif" font-size="13" font-weight="bold" fill="#24292f">
    Распределение статусов проверок (всего: {len(results)})
  </text>
  <rect x="{bar_x}" y="{bar_y}" width="{bar_w}" height="{bar_h}" rx="4" fill="#eaeef2"/>
  {''.join(segments_svg)}

  <text x="30" y="174" font-family="Arial, sans-serif" font-size="12" fill="#2ea043" font-weight="bold">OK: {counts['OK']}</text>
  <text x="110" y="174" font-family="Arial, sans-serif" font-size="12" fill="#9a6700" font-weight="bold">WARN: {counts['WARN']}</text>
  <text x="210" y="174" font-family="Arial, sans-serif" font-size="12" fill="#cf222e" font-weight="bold">FAIL: {counts['FAIL']}</text>
  <text x="305" y="174" font-family="Arial, sans-serif" font-size="12" fill="#0969da" font-weight="bold">INFO: {counts['INFO']}</text>

  <line x1="30" y1="186" x2="690" y2="186" stroke="#d8dee4" stroke-width="1"/>
  <g font-family="Arial, sans-serif">
    {''.join(cat_lines)}
  </g>
</svg>
"""


def run_audit(home: Path) -> list[CheckResult]:
    results: list[CheckResult] = []
    results.append(check_home_permissions(home))
    results.extend(check_ssh_directory(home))
    results.extend(check_system_files())
    results.append(check_world_writable_home(home))
    results.append(check_listening_ports())
    results.append(check_firewall())
    results.extend(check_ssh_server())
    results.extend(check_system_hygiene())
    return results


def print_console_report(results: list[CheckResult], score: int, host: str) -> None:
    colors = {
        "OK": "\033[92m",
        "WARN": "\033[93m",
        "FAIL": "\033[91m",
        "INFO": "\033[94m",
    }
    reset = "\033[0m"
    use_color = sys.stdout.isatty()

    print(f"\n=== Аудит безопасности Linux ({host}) ===")
    for r in results:
        tag = f"[{r.status}]"
        if use_color:
            tag = f"{colors[r.status]}{tag}{reset}"
        print(f"{tag:16} {r.category} | {r.name}: {r.details}")
        if r.recommendation:
            print(f"                 -> Рекомендация: {r.recommendation}")
    print(f"\nИтоговый индекс безопасности: {score} / 100\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Аудит базовой безопасности Linux")
    parser.add_argument("--output-dir", default="reports", help="Каталог для сохранения отчетов")
    parser.add_argument("--home", default=str(Path.home()), help="Домашний каталог для проверки")
    args = parser.parse_args()

    home = Path(args.home).expanduser().resolve()
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now().astimezone()
    ts_human = now.strftime("%Y-%m-%d %H:%M:%S %Z")
    ts_file = now.strftime("%Y-%m-%d_%H-%M-%S")
    host = socket.gethostname()

    results = run_audit(home)
    score = calculate_score(results)
    print_console_report(results, score, host)

    md_path = out_dir / f"audit_report_{ts_file}.md"
    json_path = out_dir / f"audit_report_{ts_file}.json"
    svg_path = out_dir / "audit_summary.svg"

    md_path.write_text(generate_markdown_report(results, score, host, ts_human), encoding="utf-8")
    json_payload = {
        "host": host,
        "timestamp": ts_human,
        "score": score,
        "checks": [asdict(r) for r in results],
    }
    json_path.write_text(json.dumps(json_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    svg_path.write_text(generate_svg_summary(results, score, host, ts_human), encoding="utf-8")

    print(f"Сохранены отчеты:\n  - {md_path}\n  - {json_path}\n  - {svg_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
