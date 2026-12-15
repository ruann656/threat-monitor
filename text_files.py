"""Чтение текстовых файлов проекта: лога Suricata, .env, примеров ответов.

Все эти файлы обычно записаны в UTF-8, но файл, созданный средствами
Windows (Блокнот, PowerShell), может быть сохранён в UTF-16 или с меткой
кодировки (BOM) в начале. Здесь кодировка определяется по первым байтам
файла, а символы, которые не удаётся прочитать, заменяются — файл в
«чужой» кодировке не обрывает работу скрипта.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path

# Обычный UTF-8; метка BOM в начале файла, если она есть, отбрасывается.
DEFAULT_ENCODING = "utf-8-sig"

# Метка кодировки (BOM) в начале файла → кодировка.
BOM_MARKS = (
    (b"\xef\xbb\xbf", "utf-8-sig"),
    (b"\xff\xfe\x00\x00", "utf-32"),
    (b"\x00\x00\xfe\xff", "utf-32"),
    (b"\xff\xfe", "utf-16"),
    (b"\xfe\xff", "utf-16"),
)


def detect_encoding(path: Path) -> str:
    """Определяет кодировку файла по метке BOM; без метки — UTF-8."""
    try:
        with open(path, "rb") as file:
            head = file.read(4)
    except OSError:
        return DEFAULT_ENCODING
    for mark, encoding in BOM_MARKS:
        if head.startswith(mark):
            return encoding
    return DEFAULT_ENCODING


@contextmanager
def open_text(path: Path):
    """Открывает текстовый файл для чтения.

    errors="replace" заменяет нечитаемые символы вместо аварийного
    завершения.
    """
    with open(path, encoding=detect_encoding(path),
              errors="replace") as file:
        yield file


def read_text(path: Path) -> str:
    """Читает текстовый файл целиком (так читается файл .env)."""
    return Path(path).read_text(encoding=detect_encoding(path),
                                errors="replace")
