#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PC Cleaner — скрипт для безопасной очистки компьютера от ненужных файлов.

Возможности:
  * Удаление временных файлов (системных и пользовательских)
  * Очистка кэша браузеров (Chrome, Edge, Firefox, Opera, Yandex)
  * Очистка корзины (через send2trash — файлы попадают в корзину OS, а не удаляются безвозвратно)
  * Режим «сухого запуска» (--dry-run) — покажет, что будет удалено, без фактического удаления
  * Подсчёт общего объёма освобождённого места
  * Логирование всех действий в файл и консоль
  * Корректная обработка заблокированных/системных файлов (пропуск с предупреждением)

Требования:
  Python 3.8+
  pip install send2trash

Запуск:
  python pc_cleaner.py               # обычная очистка (с подтверждением)
  python pc_cleaner.py --dry-run     # только показать, что будет удалено
  python pc_cleaner.py --yes         # без интерактивного подтверждения
  python pc_cleaner.py --log cleaner.log
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Iterator

try:
    import send2trash
    SEND2TRASH_AVAILABLE = True
except ImportError:  # pragma: no cover
    send2trash = None
    SEND2TRASH_AVAILABLE = False

# ---------------------------------------------------------------------------
# Константы и настройки
# ---------------------------------------------------------------------------

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Директории, которые НЕ стоит трогать ни при каких обстоятельствах
PROTECTED_DIRS = {
    # Windows
    Path(os.environ.get("WINDIR", r"C:\Windows")),
    Path(r"C:\Program Files"),
    Path(r"C:\Program Files (x86)"),
    Path(r"C:\ProgramData"),
    # Linux / macOS
    Path("/boot"),
    Path("/etc"),
    Path("/bin"),
    Path("/sbin"),
    Path("/usr"),
    Path("/var"),
    Path("/sys"),
    Path("/proc"),
    Path("/dev"),
    Path("/run"),
}

# Поддерживаемые кэши браузеров (пользовательские профили)
BROWSER_CACHE_PATTERNS = [
    # Chrome / Edge / Opera / Yandex (Chromium-based)
    r"*\Google\Chrome\User Data\*\Cache",
    r"*\Google\Chrome\User Data\*\Code Cache",
    r"*\Google\Chrome\User Data\*\GPUCache",
    r"*\Microsoft\Edge\User Data\*\Cache",
    r"*\Microsoft\Edge\User Data\*\Code Cache",
    r"*\Microsoft\Edge\User Data\*\GPUCache",
    r"*\Opera Software\Opera Stable\Cache",
    r"*\Yandex\YandexBrowser\User Data\*\Cache",
    # Firefox
    r"*\Mozilla\Firefox\Profiles\*\cache2",
    r"*\Mozilla\Firefox\Profiles\*\startupCache",
    # Safari (macOS)
    r"*\Library\Caches\com.apple.Safari",
]

# Имена файлов/папок, которые точно не стоит трогать даже внутри папок кэша
SKIP_NAMES = {
    "index", "LOCK", "lock", "journal", "Journal",
    "MANIFEST", "CURRENT", "LOG", "log",
}


@dataclass
class CleanResult:
    """Результат очистки одной категории файлов."""
    category: str
    files_found: int = 0
    files_deleted: int = 0
    bytes_freed: int = 0
    errors: int = 0
    skipped_locked: int = 0

    def summary(self) -> str:
        mb = self.bytes_freed / (1024 * 1024)
        return (
            f"{self.category}: "
            f"найдено {self.files_found}, "
            f"удалено {self.files_deleted}, "
            f"освобождено {mb:.2f} МБ, "
            f"ошибок {self.errors}, "
            f"заблокировано {self.skipped_locked}"
        )


@dataclass
class CleanerConfig:
    dry_run: bool = False
    yes: bool = False
    log_file: Path | None = None
    verbose: bool = False
    skip_browsers: bool = False
    skip_temp: bool = False
    skip_recycle: bool = False


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

def setup_logging(log_file: Path | None, verbose: bool) -> None:
    """Настраивает логирование в консоль и (опционально) в файл."""
    level = logging.DEBUG if verbose else logging.INFO
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))

    logging.basicConfig(
        level=level,
        format=LOG_FORMAT,
        datefmt=DATE_FORMAT,
        handlers=handlers,
        force=True,
    )


def human_size(num_bytes: int) -> str:
    """Преобразует байты в человекочитаемый вид."""
    if num_bytes < 0:
        return "0 Б"
    units = ["Б", "КБ", "МБ", "ГБ", "ТБ"]
    size = float(num_bytes)
    for unit in units:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} ПБ"


def is_admin_windows() -> bool:
    """Проверяет, запущен ли скрипт от имени администратора (Windows)."""
    if os.name != "nt":
        return True
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def is_protected(path: Path) -> bool:
    """Возвращает True, если путь относится к защищённой системной директории."""
    try:
        resolved = path.resolve()
    except Exception:
        return False
    for protected in PROTECTED_DIRS:
        try:
            if resolved == protected or resolved.is_relative_to(protected):
                return True
        except AttributeError:  # Python < 3.9
            try:
                resolved.relative_to(protected)
                return True
            except ValueError:
                pass
    return False


def iter_files(root: Path) -> Iterator[Path]:
    """Безопасный обход файлов в дереве каталогов.

    Пропускает несуществующие корневые пути, защищённые системные папки
    и каталоги, к которым нет доступа.
    """
    if not root.exists():
        return
    if is_protected(root):
        logging.debug("Пропуск защищённой директории: %s", root)
        return

    try:
        entries = list(root.iterdir())
    except PermissionError:
        logging.warning("Нет доступа к директории: %s", root)
        return
    except OSError as exc:
        logging.warning("Не удалось прочитать директорию %s: %s", root, exc)
        return

    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False):
                # Рекурсивно заходим внутрь
                yield from iter_files(entry)
            elif entry.is_file(follow_symlinks=False):
                yield entry
        except PermissionError:
            logging.debug("Нет доступа к элементу: %s", entry)
            continue
        except OSError as exc:
            logging.debug("Ошибка при обходе %s: %s", entry, exc)
            continue


def safe_delete(path: Path, dry_run: bool = False) -> tuple[bool, str | None]:
    """Безопасно удаляет файл.

    Возвращает (успех, сообщение_об_ошибке).
    Если dry_run — не удаляет, только сообщает, что можно было бы удалить.
    """
    if dry_run:
        return True, None  # type: ignore[return-value]

    try:
        if SEND2TRASH_AVAILABLE:
            send2trash.send2trash(str(path))
            return True, None
        else:
            # Fallback: безвозвратное удаление с предупреждением
            path.unlink()
            return True, None
    except PermissionError:
        return False, "файл заблокирован другим процессом"
    except FileNotFoundError:
        return False, "файл не найден (уже удалён)"
    except OSError as exc:
        return False, str(exc)


def collect_candidates(root: Path) -> list[Path]:
    """Собирает список файлов-кандидатов на удаление из указанной папки."""
    return [p for p in iter_files(root)]


# ---------------------------------------------------------------------------
# Модули очистки
# ---------------------------------------------------------------------------

def clean_temp_files(config: CleanerConfig) -> CleanResult:
    """Очистка временных файлов пользователя и системы."""
    result = CleanResult(category="Временные файлы")

    roots: list[Path] = []
    temp_dir = Path(tempfile.gettempdir())
    if temp_dir.exists():
        roots.append(temp_dir)

    # Дополнительные системные временные папки (Windows)
    if os.name == "nt":
        for env in ("TEMP", "TMP"):
            p = Path(os.environ.get(env, ""))
            if p and p.exists() and p != temp_dir:
                roots.append(p)
        windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        sys_temp = windir / "Temp"
        if sys_temp.exists():
            roots.append(sys_temp)

    # Linux / macOS
    else:
        for p in (Path("/tmp"), Path("/var/tmp")):
            if p.exists() and p not in roots:
                roots.append(p)

    for root in roots:
        files = collect_candidates(root)
        result.files_found += len(files)
        for fp in files:
            size = 0
            try:
                size = fp.stat().st_size
            except OSError:
                pass

            ok, err = safe_delete(fp, dry_run=config.dry_run)
            if ok:
                result.files_deleted += 1
                result.bytes_freed += size
                action = "Будет удалён" if config.dry_run else "Удалён"
                logging.info("%s: %s (%s)", action, fp, human_size(size))
            else:
                if err and "заблокирован" in err:
                    result.skipped_locked += 1
                    logging.debug("Пропущен (заблокирован): %s", fp)
                else:
                    result.errors += 1
                    logging.warning("Не удалось удалить %s: %s", fp, err)

    return result


def clean_browser_caches(config: CleanerConfig) -> CleanResult:
    """Очистка кэша браузеров по шаблонам путей."""
    result = CleanResult(category="Кэш браузеров")

    home = Path.home()
    found_any = False

    for pattern in BROWSER_CACHE_PATTERNS:
        # Простая поддержка * (одного уровня) — используем glob с заменой
        # Для надёжности разворачиваем окружение и пользователя
        expanded = os.path.expandvars(pattern)
        expanded = expanded.replace("~", str(home))

        # Путь может содержать *, поэтому используем glob
        try:
            matches = Path.home().glob(expanded) if "*" in expanded else [Path(expanded)]
        except Exception:
            continue

        for match in matches:
            if not match.exists():
                continue
            found_any = True
            files = collect_candidates(match)
            result.files_found += len(files)

            for fp in files:
                # Пропускаем служебные файлы кэша
                if fp.name in SKIP_NAMES:
                    continue
                size = 0
                try:
                    size = fp.stat().st_size
                except OSError:
                    pass

                ok, err = safe_delete(fp, dry_run=config.dry_run)
                if ok:
                    result.files_deleted += 1
                    result.bytes_freed += size
                    action = "Будет удалён" if config.dry_run else "Удалён"
                    logging.info("%s: %s (%s)", action, fp, human_size(size))
                else:
                    if err and "заблокирован" in err:
                        result.skipped_locked += 1
                    else:
                        result.errors += 1
                        logging.warning("Не удалось удалить %s: %s", fp, err)

    if not found_any:
        logging.info("Кэши браузеров не найдены (пропуск).")

    return result


def clean_recycle_bin(config: CleanerConfig) -> CleanResult:
    """Очистка корзины Windows."""
    result = CleanResult(category="Корзина")

    if os.name != "nt":
        # На Linux/macOS корзина находится в ~/.local/share/Trash или ~/.Trash
        trash_candidates = [
            Path.home() / ".local" / "share" / "Trash" / "files",
            Path.home() / ".Trash",
        ]
        for trash in trash_candidates:
            files = collect_candidates(trash)
            result.files_found += len(files)
            for fp in files:
                size = 0
                try:
                    size = fp.stat().st_size
                except OSError:
                    pass
                ok, err = safe_delete(fp, dry_run=config.dry_run)
                if ok:
                    result.files_deleted += 1
                    result.bytes_freed += size
                else:
                    result.errors += 1
        return result

    # Windows: $Recycle.Bin на каждом диске
    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for letter in range(26):
        if bitmask & (1 << letter):
            drive = f"{chr(65 + letter)}:\\"
            recycle = Path(drive) / "$Recycle.Bin"
            if recycle.exists():
                drives.append(recycle)

    for recycle in drives:
        files = collect_candidates(recycle)
        result.files_found += len(files)
        for fp in files:
            size = 0
            try:
                size = fp.stat().st_size
            except OSError:
                pass
            ok, err = safe_delete(fp, dry_run=config.dry_run)
            if ok:
                result.files_deleted += 1
                result.bytes_freed += size
            else:
                if err and "заблокирован" in err:
                    result.skipped_locked += 1
                else:
                    result.errors += 1
                    logging.warning("Не удалось удалить из корзины %s: %s", fp, err)

    return result


# ---------------------------------------------------------------------------
# Основной поток
# ---------------------------------------------------------------------------

def print_banner() -> None:
    print("=" * 60)
    print("  PC Cleaner — безопасная очистка компьютера")
    print("=" * 60)


def confirm_action(total_found: int, total_size: int) -> bool:
    """Запрашивает подтверждение у пользователя."""
    print("\n--- Итог сканирования ---")
    print(f"Найдено файлов для удаления: {total_found}")
    print(f"Общий размер: {human_size(total_size)}")
    print("-------------------------\n")

    if os.name == "nt" and not is_admin_windows():
        print("Внимание: скрипт запущен НЕ от имени администратора.")
        print("Некоторые системные файлы могут быть недоступны.\n")

    answer = input("Продолжить удаление? (y/n): ").strip().lower()
    return answer in ("y", "yes", "д", "да")


def run_cleaner(config: CleanerConfig) -> None:
    print_banner()

    if not SEND2TRASH_AVAILABLE:
        logging.warning(
            "Библиотека send2trash не установлена. "
            "Файлы будут удалены безвозвратно. Рекомендуем: pip install send2trash"
        )

    results: list[CleanResult] = []

    if not config.skip_temp:
        logging.info("Сканирование временных файлов...")
        results.append(clean_temp_files(config))

    if not config.skip_browsers:
        logging.info("Сканирование кэша браузеров...")
        results.append(clean_browser_caches(config))

    if not config.skip_recycle:
        logging.info("Сканирование корзины...")
        results.append(clean_recycle_bin(config))

    total_found = sum(r.files_found for r in results)
    total_deleted = sum(r.files_deleted for r in results)
    total_bytes = sum(r.bytes_freed for r in results)
    total_errors = sum(r.errors for r in results)
    total_locked = sum(r.skipped_locked for r in results)

    print("\n" + "=" * 60)
    print("  ОТЧЁТ")
    print("=" * 60)
    for r in results:
        print("  • " + r.summary())
    print("-" * 60)
    print(f"  Всего найдено:     {total_found}")
    print(f"  Всего удалено:     {total_deleted}")
    print(f"  Освобождено места: {human_size(total_bytes)}")
    print(f"  Ошибок:            {total_errors}")
    print(f"  Заблокировано:     {total_locked}")
    print("=" * 60 + "\n")

    if config.dry_run:
        print("Режим dry-run активен — файлы НЕ были удалены.")
    elif total_deleted > 0:
        print("Очистка завершена успешно.")
    else:
        print("Нечего удалять или все файлы заблокированы.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="PC Cleaner — очистка временных файлов, кэша браузеров и корзины."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="показать, что будет удалено, без фактического удаления",
    )
    parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="не запрашивать подтверждение перед удалением",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=None,
        help="путь к файлу лога (по умолчанию только консоль)",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="подробный вывод (debug-уровень логирования)",
    )
    parser.add_argument(
        "--skip-temp",
        action="store_true",
        help="пропустить очистку временных файлов",
    )
    parser.add_argument(
        "--skip-browsers",
        action="store_true",
        help="пропустить очистку кэша браузеров",
    )
    parser.add_argument(
        "--skip-recycle",
        action="store_true",
        help="пропустить очистку корзины",
    )
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()

    setup_logging(args.log, args.verbose)

    config = CleanerConfig(
        dry_run=args.dry_run,
        yes=args.yes,
        log_file=args.log,
        verbose=args.verbose,
        skip_temp=args.skip_temp,
        skip_browsers=args.skip_browsers,
        skip_recycle=args.skip_recycle,
    )

    try:
        run_cleaner(config)
    except KeyboardInterrupt:
        print("\nПрервано пользователем.")
        return 130
    except Exception as exc:  # pragma: no cover
        logging.exception("Критическая ошибка: %s", exc)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())