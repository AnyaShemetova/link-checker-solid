from state_library import LinkChecker

def main():
    print("=== Модуль проверки ссылок (паттерн Состояние) ===\n")
    # Создаём контекст
    checker = LinkChecker('malware_links.txt', 'benign_domains.txt')
    
    print(f"\nТекущее состояние: {checker.get_status()}\n")
    
    while True:
        url = input("Введите ссылку для проверки (или 'exit' для выхода): ").strip()
        if url.lower() == 'exit':
            print("Выход из программы.")
            break
        if not url:
            print("Пустая ссылка. Попробуйте снова.\n")
            continue
        # Делегируем обработку текущему состоянию
        checker.check(url)
        
        print(f"\nТекущее состояние: {checker.get_status()}\n")

if __name__ == '__main__':
    main()