from abc import ABC, abstractmethod
from typing import Tuple

class ILinkVerifier(ABC):
    """
    Целевой интерфейс, на который рассчитан клиент.
    Объявляет метод check(), возвращающий текст вердикта, цвет.
    """
    @abstractmethod
    def check(self, url: str) -> Tuple[str, str]:
        pass

class ExternalLinkChecker:
    #Адаптируемый класс, несовместимый с ILinkVerifier
    def analyze(self, url: str) -> dict:
        #Возвращает результат проверки в формате словаря, имитация работы внешнего сервиса (например, апи)
        if 'evil' in url or 'malware' in url or 'phishing' in url:
            return {'status': 'malicious', 'risk': 95}
        elif 'google' in url or 'github' in url or 'yandex' in url:
            return {'status': 'safe', 'risk': 0}
        else:
            return {'status': 'unknown', 'risk': 50}

class ExternalLinkCheckerAdapter(ILinkVerifier):
    #Адаптер объекта
    def __init__(self, external: ExternalLinkChecker):
        self.external = external

    def check(self, url: str) -> Tuple[str, str]:
        # Делегация работы адаптируемому объекту
        result = self.external.analyze(url)

        # Преобразование формата в формат целевого интерфейса 
        status = result['status']
        risk = result['risk']

        if status == 'malicious':
            return 'ВРЕДОНОСНЫЙ', 'red'
        elif status == 'safe':
            return 'БЕЗОПАСНЫЙ', 'green'
        else:
            return f'ПОДОЗРИТЕЛЬНЫЙ (риск={risk}%)', 'orange'