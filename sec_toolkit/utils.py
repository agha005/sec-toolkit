"""Shared utilities: HTTP session factory, logging, output helpers."""
import sys
import requests
import urllib3
from colorama import Fore, Style, init

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
init(autoreset=True)


def make_session(headers: dict = None, proxy: str = None, timeout: int = 10) -> requests.Session:
    session = requests.Session()
    session.verify = False
    session.timeout = timeout
    session.headers.update({
        "User-Agent": "sec-toolkit/1.0 (authorized-pentest)",
        **(headers or {}),
    })
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
    return session


def info(msg: str):
    print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {msg}")


def success(msg: str):
    print(f"{Fore.GREEN}[+]{Style.RESET_ALL} {msg}")


def warn(msg: str):
    print(f"{Fore.YELLOW}[!]{Style.RESET_ALL} {msg}")


def fail(msg: str):
    print(f"{Fore.RED}[-]{Style.RESET_ALL} {msg}")


def banner(title: str):
    width = 60
    print(f"\n{Fore.MAGENTA}{'=' * width}")
    print(f"  {title}")
    print(f"{'=' * width}{Style.RESET_ALL}\n")
