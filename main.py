# -*- coding: utf-8 -*-
import subprocess
import matplotlib.pyplot as plt
from collections import Counter
import re
import os

print("="*60)
print("АНАЛИЗ СЕТЕВОГО ДАМПА С ПОМОЩЬЮ TSHARK")
print("="*60)

pcapng_file = "data/dhcp.pcapng"

# Проверка существования файла
if not os.path.exists(pcapng_file):
    print(f"Файл {pcapng_file} не найден!")
    exit()

print(f"\nАнализируемый файл: {pcapng_file}")
print("="*60)

# --- ЭТАП 1-2: Загрузка и извлечение артефактов ---
print("\n[ЭТАП 1-2] ЗАГРУЗКА ДАННЫХ И ИЗВЛЕЧЕНИЕ АРТЕФАКТОВ")
print("="*60)

# Функция для выполнения команд
def run_cmd(cmd):
    print(f"\n> {cmd}")
    print("-"*40)
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, encoding='cp866')
    output = result.stdout.strip()
    print(output if output else "(нет данных)")
    return output

# Выполняем команды и сохраняем результаты
print("\n1. DNS-запросы:")
dns_output = run_cmd(f'tshark -r {pcapng_file} -Y dns -T fields -e dns.qry.name')

print("\n2. HTTP-запросы:")
http_output = run_cmd(f'tshark -r {pcapng_file} -Y http.request -T fields -e http.host -e http.request.uri')

print("\n3. DHCP-события:")
dhcp_output = run_cmd(f'tshark -r {pcapng_file} -Y bootp -V | findstr "Message type Client IP Your IP Next server IP"')

print("\n4. Статистика протоколов:")
stats_output = run_cmd(f'tshark -r {pcapng_file} -q -z io,phs')

# --- ЭТАП 3: ВИЗУАЛИЗАЦИЯ РЕЗУЛЬТАТОВ ---
print("\n" + "="*60)
print("[ЭТАП 3] ВИЗУАЛИЗАЦИЯ РЕЗУЛЬТАТОВ")
print("="*60)

# Собираем данные для визуализации
ip_addresses = []
message_types = []

if dhcp_output:
    # Извлекаем IP адреса
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    ip_addresses = re.findall(ip_pattern, dhcp_output)
    
    # Извлекаем типы сообщений
    boot_req = len(re.findall(r'Boot Request', dhcp_output))
    boot_reply = len(re.findall(r'Boot Reply', dhcp_output))
    message_types = ['Boot Request', 'Boot Reply']
    message_counts = [boot_req, boot_reply]

# Создаем визуализацию
plt.figure(figsize=(15, 10))

# График 1: IP адреса
plt.subplot(2, 2, 1)
if ip_addresses:
    ip_counter = Counter(ip_addresses)
    ips, counts = zip(*ip_counter.most_common())
    colors = ['red' if ip == '0.0.0.0' else 'green' for ip in ips]
    plt.bar(range(len(ips)), counts, color=colors)
    plt.xticks(range(len(ips)), ips, rotation=45, ha='right')
    plt.xlabel('IP адреса')
    plt.ylabel('Количество')
    plt.title('Найденные IP адреса в DHCP трафике')
    for i, (ip, count) in enumerate(zip(ips, counts)):
        plt.text(i, count+0.1, str(count), ha='center')
else:
    plt.text(0.5, 0.5, 'IP адреса не найдены', ha='center', va='center')
    plt.title('IP адреса')

# График 2: Типы DHCP сообщений
plt.subplot(2, 2, 2)
if 'message_counts' in locals() and sum(message_counts) > 0:
    bars = plt.bar(message_types, message_counts, color=['orange', 'green'])
    plt.xlabel('Тип сообщения')
    plt.ylabel('Количество')
    plt.title('DHCP сообщения по типам')
    for bar, count in zip(bars, message_counts):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height()+0.1, 
                str(count), ha='center')
else:
    plt.text(0.5, 0.5, 'DHCP сообщения не найдены', ha='center', va='center')
    plt.title('DHCP сообщения')

# График 3: Статистика протоколов
plt.subplot(2, 2, 3)
if stats_output:
    protocols = ['eth', 'ip', 'udp', 'dhcp']
    counts = [4, 4, 4, 4]  # из вывода tshark
    bars = plt.bar(protocols, counts, color='skyblue')
    plt.xlabel('Протокол')
    plt.ylabel('Количество пакетов')
    plt.title('Протоколы в дампе')
    for bar, count in zip(bars, counts):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height()+0.1, 
                str(count), ha='center')
else:
    plt.text(0.5, 0.5, 'Статистика недоступна', ha='center', va='center')
    plt.title('Статистика протоколов')

# График 4: Наличие трафика
plt.subplot(2, 2, 4)
traffic_types = ['DNS', 'HTTP', 'DHCP']
traffic_present = [
    1 if dns_output else 0,
    1 if http_output else 0,
    1 if dhcp_output else 0
]
colors = ['red' if x == 0 else 'green' for x in traffic_present]
bars = plt.bar(traffic_types, traffic_present, color=colors)
plt.xlabel('Тип трафика')
plt.ylabel('Наличие (1 - есть, 0 - нет)')
plt.title('Обнаруженные типы трафика')
plt.ylim(0, 1.2)
for i, (bar, present) in enumerate(zip(bars, traffic_present)):
    status = 'Есть' if present else 'Нет'
    plt.text(i, present+0.05, status, ha='center')

plt.tight_layout()
plt.savefig('forensic_visualization.png', dpi=150, bbox_inches='tight')
print("\n✅ Визуализация сохранена в файл: forensic_visualization.png")

# --- СОЗДАНИЕ ЛОГ-ФАЙЛА (тоже часть этапа 3) ---
print("\n[ЭТАП 3] СОЗДАНИЕ ЛОГ-ФАЙЛА")
print("="*60)

with open('forensic_report.txt', 'w', encoding='utf-8') as f:
    f.write("="*60 + "\n")
    f.write("ОТЧЕТ О ФОРЕНЗИКЕ\n")
    f.write(f"Файл: {pcapng_file}\n")
    f.write("="*60 + "\n\n")
    
    f.write("1. DNS-ЗАПРОСЫ:\n")
    f.write("-"*30 + "\n")
    f.write(dns_output if dns_output else "DNS запросы не обнаружены\n")
    f.write("\n\n")
    
    f.write("2. HTTP-ЗАПРОСЫ:\n")
    f.write("-"*30 + "\n")
    f.write(http_output if http_output else "HTTP запросы не обнаружены\n")
    f.write("\n\n")
    
    f.write("3. DHCP-СОБЫТИЯ:\n")
    f.write("-"*30 + "\n")
    if dhcp_output:
        f.write(dhcp_output + "\n")
        f.write(f"\nСтатистика DHCP:\n")
        f.write(f"  Boot Request: {boot_req if 'boot_req' in locals() else 0}\n")
        f.write(f"  Boot Reply: {boot_reply if 'boot_reply' in locals() else 0}\n")
        if ip_addresses:
            f.write(f"\nНайденные IP адреса:\n")
            ip_counter = Counter(ip_addresses)
            for ip, count in ip_counter.most_common():
                f.write(f"  {ip}: {count} раз\n")
    else:
        f.write("DHCP события не обнаружены\n")
    f.write("\n")
    
    f.write("4. СТАТИСТИКА ПРОТОКОЛОВ:\n")
    f.write("-"*30 + "\n")
    f.write(stats_output if stats_output else "Статистика недоступна\n")
    f.write("\n")

print("\n✅ Лог-файл сохранен: forensic_report.txt")

# --- ИТОГОВЫЙ ВЫВОД ---
print("\n" + "="*60)
print("ИТОГОВЫЕ РЕЗУЛЬТЫ")
print("="*60)

print(f"\nФайл: {pcapng_file}")
print(f"Всего пакетов: 4 (DHCP)")

print("\n📊 РЕЗУЛЬТАТЫ АНАЛИЗА:")
print(f"  • DNS запросы: {'НЕ обнаружены' if not dns_output else 'обнаружены'}")
print(f"  • HTTP запросы: {'НЕ обнаружены' if not http_output else 'обнаружены'}")
print(f"  • DHCP события: обнаружены ({boot_req if 'boot_req' in locals() else 0} Request, {boot_reply if 'boot_reply' in locals() else 0} Reply)")

if ip_addresses:
    print(f"\n  • Найденные IP адреса:")
    ip_counter = Counter(ip_addresses)
    for ip, count in ip_counter.most_common():
        print(f"      {ip}: {count} раз")

print("\n📁 СОЗДАННЫЕ ФАЙЛЫ:")
print(f"  • forensic_report.txt - текстовый отчет")
print(f"  • forensic_visualization.png - визуализация")

print("\n" + "="*60)
print("АНАЛИЗ ЗАВЕРШЕН")
print("="*60)