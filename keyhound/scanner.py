import zipfile

from .rules import RULES

SKIP_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp3", ".mp4",
                   ".ogg", ".ttf", ".otf")
MAX_FILE_SIZE = 10 * 1024 * 1024  # skip entries larger than 10 MB
MAX_ARCHIVE_ENTRIES = 10_000
MAX_TOTAL_UNCOMPRESSED_SIZE = 100 * 1024 * 1024  # 100 MB aggregate scan budget
BINARY_XML_MAGIC = b"\x03\x00\x08\x00"  # header of compiled Android binary XML


def mask(value):
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * 6 + value[-2:]


def scan_apk(apk_path, should_stop=lambda: False):
    findings, seen = [], set()
    stats = {
        "files_total": 0, "files_scanned": 0, "files_skipped": 0,
        "bytes_read": 0, "aborted": False,
    }

    with zipfile.ZipFile(apk_path) as apk:
        entries = apk.infolist()
        stats["files_total"] = len(entries)
        total_uncompressed_size = 0

        for index, info in enumerate(entries):
            if index >= MAX_ARCHIVE_ENTRIES:
                stats["files_skipped"] += len(entries) - index
                break
            if should_stop():
                stats["aborted"] = True
                break
            name = info.filename
            if (info.is_dir() or name.lower().endswith(SKIP_EXTENSIONS)
                    or info.file_size > MAX_FILE_SIZE):
                stats["files_skipped"] += 1
                continue

            if total_uncompressed_size + info.file_size > MAX_TOTAL_UNCOMPRESSED_SIZE:
                stats["files_skipped"] += len(entries) - index
                break

            total_uncompressed_size += info.file_size
            raw = apk.read(info)
            stats["files_scanned"] += 1
            stats["bytes_read"] += len(raw)

            if name == "AndroidManifest.xml" and raw.startswith(BINARY_XML_MAGIC):
                findings.append({
                    "rule_id": "INFO001", "title": "Binary AndroidManifest.xml "
                    "(decode with apktool to check manifest flags)",
                    "severity": "INFO", "category": "storage", "file": name,
                    "line": None, "match": ""})
                continue

            text = raw.decode("latin-1") 
            for rule in RULES:
                for m in rule.pattern.finditer(text):
                    value = mask(m.group(0)) if rule.category == "secret" else m.group(0)[:80]
                    key = (name, rule.rule_id, value)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append({
                        "rule_id": rule.rule_id, "title": rule.title,
                        "severity": rule.severity, "category": rule.category,
                        "file": name, "line": text.count("\n", 0, m.start()) + 1,
                        "match": value})
    return findings, stats
