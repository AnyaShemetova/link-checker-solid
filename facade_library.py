import os
from urllib.parse import urlparse
from typing import Tuple

def _load_lines(filepath: str) -> set:
    #Загрузка строк из файла в множество
    if not os.path.exists(filepath):
        print(f"[WARN] Файл {filepath} не найден. База будет пустой.")
        return set()
    with open(filepath, 'r', encoding='utf-8') as f:
        return {line.strip() for line in f if line.strip()}

class FileLinkDatabase:
    #Класс подсистемы: загрузка баз из файлов
    def __init__(self, malware_path: str, benign_path: str):
        self.malware_path = malware_path
        self.benign_path = benign_path

    def load_malware(self) -> set:
        return _load_lines(self.malware_path)

    def load_benign(self) -> set:
        return _load_lines(self.benign_path)

class StandardUrlParser:
    #Класс подсистемы: извлечение домена из URL
    def get_domain(self, url: str) -> str:
        try:
            parsed = urlparse(url if '://' in url else f'http://{url}')
            host = parsed.netloc.lower()
            if host.startswith('www.'):
                host = host[4:]
            return host
        except Exception:
            return ''

class SimpleLinkVerifier:
    #Класс подсистемы: бизнес-логика проверки ссылки
    def __init__(self, malware_links: set, benign_domains: set, parser: StandardUrlParser):
        self.malware_links = malware_links
        self.benign_domains = benign_domains
        self.parser = parser

    def check(self, url: str) -> Tuple[str, str]:
        if url in self.malware_links:
            return 'ВРЕДОНОСНЫЙ', 'red'
        domain = self.parser.get_domain(url)
        if domain and domain in self.benign_domains:
            return 'БЕЗОПАСНЫЙ', 'green'
        return 'ПОДОЗРИТЕЛЬНЫЙ', 'orange'

class LinkCheckerFacade:
    """
    Фасад: предоставляет простой интерфейс check_url() для проверки ссылки.
    Хранит ссылки на классы подсистемы и сам создаёт и связывает их.
    """
    def __init__(self, malware_path: str = 'malware_links.txt',
                 benign_path: str = 'benign_domains.txt'):
        # Ссылки на классы подсистемы 
        self.database = FileLinkDatabase(malware_path, benign_path)
        self.parser = StandardUrlParser()
        self.verifier = SimpleLinkVerifier(
            self.database.load_malware(),
            self.database.load_benign(),
            self.parser
        )

    def check_url(self, url: str) -> str:
        #Единственный метод фасада, клиент вызывает только его
        text, color = self.verifier.check(url)
        return f"[{color.upper()}] {text}"