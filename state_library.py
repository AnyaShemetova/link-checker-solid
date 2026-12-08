import os
from abc import ABC, abstractmethod
from urllib.parse import urlparse
from typing import Tuple

def _load_lines(filepath: str) -> set:
    #Загрузка строк из файла в множество
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Файл {filepath} не найден")
    with open(filepath, 'r', encoding='utf-8') as f:
        return {line.strip() for line in f if line.strip()}

def _get_domain(url: str) -> str:
    #Извлечение домена из URL
    try:
        parsed = urlparse(url if '://' in url else f'http://{url}')
        host = parsed.netloc.lower()
        if host.startswith('www.'):
            host = host[4:]
        return host
    except Exception:
        return ''

class ICheckerState(ABC):
    #Абстрактный класс состояния — определяет общий интерфейс
    @abstractmethod
    def handle(self, context: 'LinkChecker', url: str) -> None:
        pass

class IdleState(ICheckerState):
    #Состояние "Ожидание"
    def handle(self, context: 'LinkChecker', url: str) -> None:
        if not url:
            print("[Idle] Пустая ссылка. Остаёмся в состоянии Idle.")
            return
        
        print("[Idle] Получена ссылка. Переход в состояние Checking...")
        context.set_state(CheckingState())
        context.state.handle(context, url)

class CheckingState(ICheckerState):
    #Состояние "Проверка"
    def handle(self, context: 'LinkChecker', url: str) -> None:
        print("[Checking] Начинаю проверку ссылки...")
        
        try:
            # Проверка по базе вредоносных ссылок
            if url in context.malware_links:
                context.last_verdict = 'ВРЕДОНОСНЫЙ'
                context.last_color = 'red'
            else:
                # Проверка по базе безопасных доменов
                domain = _get_domain(url)
                if domain and domain in context.benign_domains:
                    context.last_verdict = 'БЕЗОПАСНЫЙ'
                    context.last_color = 'green'
                else:
                    context.last_verdict = 'ПОДОЗРИТЕЛЬНЫЙ'
                    context.last_color = 'orange'
            
            print(f"[Checking] Проверка завершена. Вердикт: {context.last_verdict}")
            context.set_state(CompletedState())
            
        except Exception as e:
            print(f"[Checking] Ошибка при проверке: {e}")
            context.last_verdict = f'ОШИБКА: {str(e)}'
            context.last_color = 'red'
            context.set_state(ErrorState())

class CompletedState(ICheckerState):
    #Состояние "Завершена"
    def handle(self, context: 'LinkChecker', url: str) -> None:
        print(f"[Completed] Последний вердикт: {context.last_verdict} ({context.last_color})")
        print("[Completed] Переход в состояние Idle для следующей проверки...")
        context.set_state(IdleState())

class ErrorState(ICheckerState):
    #Состояние "Ошибка"
    def handle(self, context: 'LinkChecker', url: str) -> None:
        print(f"[Error] Последняя ошибка: {context.last_verdict}")
        print("[Error] Переход в состояние Idle после ошибки...")
        context.set_state(IdleState())

class LinkChecker:
    #хранит текущее состояние и делегирует ему обработку
    def __init__(self, malware_path: str, benign_path: str):
        self.malware_links = _load_lines(malware_path)
        self.benign_domains = _load_lines(benign_path)
        self.last_verdict = ''
        self.last_color = ''
        
        # Начальное состояние 
        self.state = IdleState()
        print(f"[LinkChecker] Инициализирован. Malware: {len(self.malware_links)}, "
              f"Benign: {len(self.benign_domains)}")
    
    def set_state(self, state: ICheckerState) -> None:
        #Смена текущего состояния
        self.state = state
    
    def check(self, url: str) -> None:
        #Делегирует обработку текущему состоянию
        self.state.handle(self, url)
    
    def get_status(self) -> str:
        #Возвращает текущее состояние
        return type(self.state).__name__