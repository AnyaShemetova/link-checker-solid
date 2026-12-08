
import os
from abc import ABC, abstractmethod
from urllib.parse import urlparse
from typing import Tuple

class IUrlParser(ABC):
    #Интерфейс парсера ссылок
    @abstractmethod
    def get_domain(self, url: str) -> str:
        pass


class ILinkVerifier(ABC):
    #Интерфейс модуля проверки ссылок
    @abstractmethod
    def check(self, url: str) -> Tuple[str, str]:
        pass

class StandardUrlParser(IUrlParser):
    #Стандартный парсер ссылок
    def get_domain(self, url: str) -> str:
        try:
            parsed = urlparse(url if '://' in url else f'http://{url}')
            host = parsed.netloc.lower()
            if host.startswith('www.'):
                host = host[4:]
            return host
        except Exception:
            return ''

class MalwareLinkVerifier(ILinkVerifier):
    #Проверка только по черному списку ссылок
    def __init__(self, malware_links: set):
        self.malware_links = malware_links

    def check(self, url: str) -> Tuple[str, str]:
        if url in self.malware_links:
            return 'ВРЕДОНОСНЫЙ', 'red'
        return 'ПОДОЗРИТЕЛЬНЫЙ', 'orange'


class DomainLinkVerifier(ILinkVerifier):
    #Проверка только по белому списку доменов
    def __init__(self, benign_domains: set, parser: IUrlParser):
        self.benign_domains = benign_domains
        self.parser = parser

    def check(self, url: str) -> Tuple[str, str]:
        domain = self.parser.get_domain(url)
        if domain and domain in self.benign_domains:
            return 'БЕЗОПАСНЫЙ', 'green'
        return 'ПОДОЗРИТЕЛЬНЫЙ', 'orange'


class CombinedLinkVerifier(ILinkVerifier):
    #Комбинированная проверка: вредоносные ссылки + безопасные домены
    def __init__(self, malware_links: set, benign_domains: set, parser: IUrlParser):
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

class VerifierFactory(ABC):
    #Абстрактная фабрика, которая объявляет фабричный метод
    @abstractmethod
    def create_verifier(self) -> ILinkVerifier:
        pass

def _load_lines(filepath: str) -> set:
    #Вспомогательная функция загрузки строк из файла в set
    if not os.path.exists(filepath):
        print(f"[WARN] Файл {filepath} не найден. База будет пустой.")
        return set()
    with open(filepath, 'r', encoding='utf-8') as f:
        return {line.strip() for line in f if line.strip()}


class MalwareVerifierFactory(VerifierFactory):
    #Фабрика, создающая проверку только по вредоносным ссылкам
    def __init__(self, filepath: str):
        self.filepath = filepath

    def create_verifier(self) -> ILinkVerifier:
        links = _load_lines(self.filepath)
        print(f"[MalwareVerifierFactory] Загружено ссылок: {len(links)}")
        return MalwareLinkVerifier(links)


class DomainVerifierFactory(VerifierFactory):
    #Фабрика, создающая проверку только по безопасным доменам
    def __init__(self, filepath: str):
        self.filepath = filepath

    def create_verifier(self) -> ILinkVerifier:
        domains = _load_lines(self.filepath)
        parser = StandardUrlParser()
        print(f"[DomainVerifierFactory] Загружено доменов: {len(domains)}")
        return DomainLinkVerifier(domains, parser)

class CombinedVerifierFactory(VerifierFactory):
    # Фабрика, создающая комбинированную проверку
    def __init__(self, malware_path: str, benign_path: str):
        self.malware_path = malware_path
        self.benign_path = benign_path

    def create_verifier(self) -> ILinkVerifier:
        malware = _load_lines(self.malware_path)
        benign = _load_lines(self.benign_path)
        parser = StandardUrlParser()
        print(f"[CombinedVerifierFactory] Ссылок: {len(malware)}, Доменов: {len(benign)}")
        return CombinedLinkVerifier(malware, benign, parser)

class LinkCheckerClient:
    #Клиент консольного приложения (линкчекер)
    def __init__(self, factory: VerifierFactory):
        self.factory = factory
        self.verifier = factory.create_verifier()

    def run(self) -> None:
        print("\n=== Проверка ссылок на безопасность ===")
        print("Введите ссылку для проверки (или 'exit' для выхода):\n")
        while True:
            url = input("Ссылка: ").strip()
            if url.lower() == 'exit':
                print("Выход из программы.")
                break
            if not url:
                print("Пустая ссылка. Попробуйте снова.\n")
                continue
            text, color = self.verifier.check(url)
            print(f"  Вердикт: {text}\n")

def main():
    print("Выберите тип проверки:")
    print("1 - только вредоносные ссылки")
    print("2 - только безопасные домены")
    print("3 - комбинированная проверка")

    choice = input("\nВаш выбор (введите число от 1 до 3): ").strip()

    if choice == '1':
        factory = MalwareVerifierFactory('malware_links.txt')
    elif choice == '2':
        factory = DomainVerifierFactory('benign_domains.txt')
    elif choice == '3':
        factory = CombinedVerifierFactory('malware_links.txt', 'benign_domains.txt')
    else:
        print("Неверный выбор. Используется комбинированная проверка.")
        factory = CombinedVerifierFactory('malware_links.txt', 'benign_domains.txt')

    client = LinkCheckerClient(factory)
    client.run()

if __name__ == '__main__':
    main()