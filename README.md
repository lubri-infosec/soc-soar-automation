# Автоматизированный мини SOC: SIEM Wazuh, Suricata IDS, Shuffle SOAR и DFIR-IRIS

Мой проект по построению контура мониторинга, первичного триажа и автоматизированного заведения инцидентов информационной безопасности (SOC) в изолированной виртуальной среде Oracle VirtualBox. В отличие от базового мониторинга, здесь реализован сквозной конвейер обработки событий: от сетевого и хостового детектирования (Suricata IDS и Wazuh SIEM) до фильтрации ложных срабатываний в Shuffle SOAR и автоматического создания карточек расследований в IRP-системе DFIR-IRIS.

## Схема стенда

Весь контур работает в изолированной виртуальной сети **`soc-lan`** (`10.20.1.0/24`) внутри Oracle VirtualBox:

<img width="1477" height="907" alt="topology" src="https://github.com/user-attachments/assets/c9b8ae37-d4f9-4bac-8a60-f5159ad65e11" />

* < **`OPNsense-Gateway`** (`10.20.1.1`) — шлюз, межсетевой экран, DHCP/DNS и сетевая система обнаружения вторжений **Suricata IDS**. Инспектирует трафик в сегменте `soc-lan`, блокирует угрозы по команде от SOAR через API и пересылает сетевые алерты в SIEM.
* < **`SIEM-OpenSearch`** (`10.20.1.10`) — сервер мониторинга на базе Ubuntu Live Server. Установлен полный стек **Wazuh** (Indexer, Server, Manager, Dashboard на базе **OpenSearch**) с настроенными лимитами JVM Heap под 4 ГБ ОЗУ. Принимает события с агентов и логи Suricata, запускает вебхуки в SOAR.
* < **`SOAR-Server`** (`10.20.1.20`) — сервер автоматизации и управления инцидентами на базе Ubuntu Live Server + Docker. Развернута визуальная SOAR-платформа **Shuffle** для оркестрации плейбуков и IRP-система **DFIR-IRIS** для ведения и расследования кейсов.
* < **`Victim-Web`** (`10.20.1.30`) — целевой веб-сервер (Ubuntu Live Server + Docker) с уязвимым приложением (DVWA) и установленным **Wazuh Agent**. Выступает основной мишенью при имитации веб и сетевых атак.
* < **`Host-Machine`** (`192.168.56.1`) — рабочее место SOC-аналитика (Windows 10 Pro), подключенное через выделенный контур управления **OOBM** для доступа к веб-интерфейсам OpenSearch, Shuffle, DFIR-IRIS и проведения атакующих сценариев.

## Над чем я работаю:

### Сеть, шлюз OPNsense и сетевой IDS Suricata

* В Oracle **VirtualBox** создана внутренняя виртуальная сеть `soc-lan` (`10.20.1.0/24`). На всех виртуальных интерфейсах сегмента активирован неразборчивый режим для перехвата транзитного трафика системой обнаружения вторжений.
* Развернут межсетевой экран **OPNsense**. Сконфигурированы сетевые интерфейсы: внешний WAN (`em0`, получение адреса по DHCP от NAT для выхода в интернет) и внутренний LAN (`em1`, статический адрес `10.20.1.1/24`).
* На интерфейсе LAN поднят DHCP-сервер с пулом адресов `10.20.1.100 – 200` для начальной инициализации узлов, а также обеспечена маршрутизация и трансляция сетевых адресов (Outbound NAT) для доступа изолированного сегмента во внешнюю сеть.
* Для безопасного администрирования стенда с хост-машины настроен выделенный канал управления **Out-of-Band Management** через интерфейс `OPT1` (`em2`, статический адрес `192.168.56.2/24`). На `OPT1` разрешен административный трафик в правилах firewall, а на хосте добавлен статический маршрут в изолированный сегмент `soc-lan`:
```cmd
route -p add 10.20.1.0 mask 255.255.255.0 192.168.56.2
```
* Настроен удаленный сбор событий (agentless) со шлюза в **Wazuh SIEM** по протоколу Syslog (UDP 514): в конфигурации `/var/ossec/etc/ossec.conf` открыт прием входящих сообщений с адреса `10.20.1.1`, а в веб-интерфейсе OPNsense (Logging -> Remote) добавлена цель отправки логов на `10.20.1.10:514`. Доставка телеметрии подтверждена прослушиванием сокета wazuh-remoted и захватом пакетов сниффером:
```bash
sudo ss -ulnp | grep 514
sudo tcpdump -i enp0s3 udp port 514 -n -c 5
```
* Активирована система обнаружения вторжений **Suricata IDS** на интерфейсах `LAN` и `OPT1` с движком сопоставления сигнатур Aho-Corasick, загружены наборы правил ET open (emerging-scan, emerging-sql, emerging-web_server, emerging-web_specific_apps, emerging-exploit) и включена передача алертов в общий поток Syslog.

### Развертывание SIEM Wazuh (OpenSearch) и оптимизация памяти

* Развернут выделенный сервер **SIEM-OpenSearch** (`siem-opensearch`) на базе Ubuntu Live Server со статическим (manual) IPv4-адресом `10.20.1.10/24` (шлюз `10.20.1.1`) и настроенным доступом по SSH с дальнейшим входом по SSH-ключам (socadmin).
* Выполнено расширение логического тома LVM (`/dev/ubuntu-vg/ubuntu-lv`) на 100% доступного дискового пространства для предотвращения блокировок индексации OpenSearch, а также добавлен файл подкачки объемом 2G с фиксацией в `/etc/fstab`:
```bash
sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv && sudo resize2fs /dev/ubuntu-vg/ubuntu-lv
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
```
* С помощью официального инсталлятора утилиты Linux `wget` развернут стек **Wazuh SIEM** через флаг `-a` (Wazuh Indexer, Server, Manager и Dashboard).
```bash
wget https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
```
* Проведена оптимизация потребления оперативной памяти: размер кучи JVM (Heap) для **Wazuh Indexer** ограничен до 1.5 GB (`-Xms1536m` / `-Xmx1536m`) в `/etc/wazuh-indexer/jvm.options` для стабильной работы всего стенда и проверен статус через `systemctl`:
```bash
sudo sed -i 's/-Xms[0-9]*[gm]/-Xms1536m/g; s/-Xmx[0-9]*[gm]/-Xmx1536m/g' /etc/wazuh-indexer/jvm.options
sudo systemctl restart wazuh-indexer
sudo systemctl status wazuh-indexer --no-pager | grep Active
```

### Развертывание SOAR Shuffle и IRP-системы DFIR-IRIS

* Развернут выделенный сервер **SOAR-Server** (`soar-server`) на базе Ubuntu Live Server со статическим (manual) IPv4-адресом `10.20.1.20/24` (шлюз `10.20.1.1`) и доступом по SSH с дальнейшим входом по SSH-ключам (socadmin).
* Выполнено расширение логического тома LVM (`/dev/ubuntu-vg/ubuntu-lv`) на 100% доступного дискового пространства и проверена связность с внешней сетью межсетевого экрана через `ping`:
```bash
sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv && sudo resize2fs /dev/ubuntu-vg/ubuntu-lv
ping -c 3 8.8.8.8
```
* Подготовлена подсистема памяти и параметры ядра для работы контейнеров OpenSearch в составе Shuffle: добавлен файл подкачки объемом 2G с фиксацией в `/etc/fstab` и увеличен лимит областей виртуальной памяти (`vm.max_map_count=262144`) в `/etc/sysctl.conf`:
```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf && sudo sysctl -p
```
* Установлены **Docker Engine** (`docker.io`), плагин **Docker Compose v2** и `git` из репозитория Ubuntu. Служба Docker включена в автозагрузку, а пользователь socadmin добавлен в группу (`docker`) для управления контейнерами без прав суперпользователя:
```bash
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
docker compose version
```
* Клонирован официальный репозиторий **Shuffle SOAR**, назначены права владельца (UID / GID `1000:1000`) на каталог хранения базы Shuffle для корректной работы непривилегированного контейнера OpenSearch, а размер кучи JVM для (`shuffle-opensearch`) ограничен до 1 GB (`-Xms1024m -Xmx1024m`):
```bash
BASE="https://github.com"; git clone "$BASE/Shuffle/Shuffle.git" && cd Shuffle
sudo chown -R 1000:1000 shuffle-database
sed -i 's/-Xms[0-9]*[gm] -Xmx[0-9]*[gm]/-Xms1024m -Xmx1024m/g' docker-compose.yml
```
* Запущены и проверены все микросервисы стека Shuffle в Docker (frontend, backend, opensearch, orborus, security). Доступ к веб-интерфейсу доступен **`http://10.20.1.20:3001`** и на **`https://10.20.1.20:3443`** с SSL-сертификатом:
```bash
docker compose up -d
docker compose ps
```
* На узел **SOAR-Server** (`10.20.1.20`) установлен и запущен **Wazuh Agent**, подключенный к менеджеру `10.20.1.10`.
* Выполнена первичная настройка веб-интерфейса Shuffle: создана учетная запись администратора (`admin@soc.local`), сконфигурирован базовый плейбук обработки инцидентов (Wazuh Alert Triage) и активирован триггер приема событий по **Webhook**.
* Проведена валидация приема и парсинга JSON-алертов на стороне SOAR путем отправки тестового события атаки (`rule.id: 31106`, `victim-web`) через утилиту `curl`. Выполнение плейбука и разбор структуры полей ($exec) подтверждены в журнале запусков Shuffle:
```bash
curl -X POST "http://10.20.1.20:3001/api/v1/hooks/webhook_fa0d97e9-dee5-42ac-9272-2aa9f357e2d3" -H "Content-Type: application/json" -d '{"rule":{"id":"31106","level":6,"description":"A web attack returned code 200 (success)"},"agent":{"name":"victim-web","ip":"10.20.1.30"},"data":{"srcip":"192.168.56.1"}}'
```
* На узле **SOAR-Server** развернута IRP-система **DFIR-IRIS** **(`v2.4.18`)**: клонирован официальный репозиторий `iris-web`, веб-интерфейс переведен на порт `8443/HTTPS` во избежание конфликтов портов, запущены микросервисы в Docker и сгенерирован API-ключ администратора для интеграции Shuffle:
```bash
cd ~/Shuffle && docker compose stop && cd ~
BASE="https://github.com"; git clone "${BASE}/dfir-iris/iris-web.git" && cd iris-web
git checkout v2.4.18
cp .env.model .env
sed -i 's/INTERFACE_HTTPS_PORT=443/INTERFACE_HTTPS_PORT=8443/g' .env
docker compose pull && docker compose up -d
```

### Подготовка атакуемого веб-сервера (Victim-Web)

* Развернут выделенный сервер **Victim-Web** (`victim-web`) на базе Ubuntu Live Server со статическим (manual) IPv4-адресом `10.20.1.30/24` (шлюз `10.20.1.1`) и настроенным доступом по SSH с дальнейшим входом по SSH-ключам (socadmin).
* Выполнено расширение логического тома LVM (`/dev/ubuntu-vg/ubuntu-lv`) на 100% доступного дискового пространства, добавлен файл подкачки `/swapfile` объемом 1G с фиксацией в `/etc/fstab` и проверена связность с внешней сетью:
```bash
sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv && sudo resize2fs /dev/ubuntu-vg/ubuntu-lv
sudo fallocate -l 1G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
ping -c 3 8.8.8.8
```
* Установлен **Docker Engine** (`docker.io`), служба включена в автозагрузку, а пользователь socadmin добавлен в группу (`docker`):
```bash
sudo apt-get update && sudo apt-get install -y docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```
* Развернут и запущен в фоновом режиме контейнер с уязвимым веб-приложением **DVWA** (`vulnerables/web-dvwa`) на порту `80/TCP` с политикой автоматического перезапуска. Доступность приложения подтверждена ответом `HTTP/1.1 302 Found`:
```bash
sudo docker run -d --name dvwa --restart unless-stopped -p 80:80 vulnerables/web-dvwa
curl -I http://localhost
```
* Выполнена инициализация базы данных DVWA через веб-интерфейс и установлен уровень защиты (`Security Level: Low`) для отработки и фиксации веб-атак (SQLi, Brute Force, Command Injection) в SIEM.
* На узел **Victim-Web** установлен и запущен **Wazuh Agent**, подключенный к менеджеру (`10.20.1.10`). Статус Active подтверждeн в Wazuh Dashboard:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
```
* Для фиксации веб-атак в SIEM каталог логов Apache внутри контейнера DVWA смонтирован на хост (`/var/log/dvwa:/var/log/apache2`), а в конфигурацию агента `/var/ossec/etc/ossec.conf` добавлен сбор `/var/log/dvwa/access.log` в формате `apache`. Проведена тестовая атака SQL Injection (`1' UNION SELECT 1,2#`), успешно зафиксированная в Wazuh Dashboard правилом `rule.id 31106` (`A web attack returned code 200 (success)`):
```bash
sudo mkdir -p /var/log/dvwa
sudo docker rm -f dvwa
sudo docker run -d --name dvwa --restart unless-stopped -p 80:80 -v /var/log/dvwa:/var/log/apache2 vulnerables/web-dvwa
sudo systemctl restart wazuh-agent
```

###  Настройка плейбуков автоматизации (SOAR Playbooks)

* Настроена автоматическая передача алертов из **Wazuh SIEM** в **Shuffle SOAR**: в конфигурацию менеджера на `siem-opensearch` через SSH добавлен нативный модуль `<integration>` с порогом критичности `level >= 6` и форматом JSON, указывающий на целевой Webhook URI плейбука:
```cmd
ssh socadmin@10.20.1.10
sudo nano /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-manager
```

```xml
<ossec_config>
  <integration>
    <name>shuffle</name>
    <hook_url>http://10.20.1.20:3001/api/v1/hooks/webhook_fa0d97e9-dee5-42ac-9272-2aa9f357e2d3</hook_url>
    <level>6</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```
* В плейбуке **Wazuh Alert Triage** реализована логика первичной фильтрации (Triage) на ветвлении триггера: настроены условия исключения фоновых проверок соответствия стандартам (`$exec.rule_id != 19011`, CIS Benchmark) и пустых системных уведомлений (`$exec.text "does not equal" null`), что позволяет пропускать в дальнейшую обработку только подтвержденные инциденты (например, `rule_id: 31106` — SQL Injection).
* В условия фильтрации ветвления добавлено исключение проверок безопасности ОС по заголовку (`$exec.title does not contain CIS Ubuntu`), что позволило полностью отсечь фоновый шум сканера конфигураций.
* В плейбук **Wazuh Alert Triage** добавлен узел исходящего HTTP-запроса (`POST https://10.20.1.20:8443/manage/cases/add` с авторизацией по `Bearer <API-ключ>`), автоматически формирующий карточку инцидента в **DFIR-IRIS** на основе полей сработавшего алерта Wazuh.

### Имитация атак и проверка реагирования (End-to-End)

* С хост-машины (`192.168.56.1`) проведена имитация атаки **SQL Injection** (`1' UNION SELECT 1,2#`) на веб-приложение **DVWA** (`http://10.20.1.30`).
* Событие из журнала `/var/log/dvwa/access.log` считано агентом `victim-web` и передано в **Wazuh SIEM**, где сработало правило `31106` (`A web attack returned code 200 (success)`).
* По настроенной интеграции Webhook-alert автоматически передан в **Shuffle SOAR**, прошел первичный триаж (фильтрацию ложных срабатываний) и инициировал создание карточки инцидента `#3` в **DFIR-IRIS** с сохранением IP-адреса источника атаки и сырого лога для расследования аналитиком.

## Что лежит в папках

Все документы и полный отчет будут лежать в папке **[/docs](./docs)**:

* **[Project_Portfolio](./docs/portfolio.pdf)** — полное описание стенда, настройка OPNsense, Suricata, OpenSearch, Shuffle и DFIR-IRIS.
* **[Playbook_SOP](./docs/reglamentforsoc.pdf)** — регламент реагирования на инциденты для аналитиков SOC L1/L2.
* **[Incident_Report](./docs/incident_info.pdf)** — отчет о расследовании инцидента по итогам тестирования.

Все скриншоты и схемы лежат в папке **[/assets](./assets)**:



Все рабочие конфигурации ключевых узлов лежат в папке **[/configs](./configs)**:
* **[opnsense-config.xml](./configs/opnsense-config.xml)** — обезличенный конфиг межсетевого экрана: сегментация интерфейсов (LAN, WAN, OPT1), правила NAT/Firewall, пересылка логов по Syslog (UDP 514) и конфигурация сетевой IDS (Suricata).
* **[siem_ossec.conf](./configs/siem_ossec.conf)** — конфигурация главного сервера Wazuh Manager: прием Syslog от шлюза, декодирование событий и нативный модуль интеграции для отправки алертов в Shuffle SOAR.
* **[siem_netplan.yaml](./configs/siem_netplan.yaml)** — сетевая конфигурация статической IP-адресации сервера SIEM в сегменте soc-lan.
* **[shuffle_docker-compose.yml](./configs/shuffle_docker-compose.yml)** — конфигурация микросервисов Shuffle SOAR с оптимизацией лимитов памяти JVM для стабильной работы в ограниченной среде.
* **[iris_docker-compose.yml](./configs/iris_docker-compose.yml)** — конфигурация стека IRP-системы DFIR-IRIS, развернутой для ведения карточек инцидентов и расследований.
* **[wazuh_alert_triage.json](./configs/wazuh_alert_triage.json)** — обезличенный экспорт плейбука из Shuffle SOAR: прием вебхуков от SIEM, ветвление с фильтрацией фонового шума (CIS Benchmark) и автоматическое создание кейса в DFIR-IRIS через REST API.
* **[soar_ossec.conf](./configs/soar_ossec.conf)** — конфигурация Wazuh Agent на сервере автоматизации и реагирования SOAR-Server.
* **[soar_netplan.yaml](./configs/soar_netplan.yaml)** — сетевая конфигурация статической IP-адресации сервера SOAR-Server.
* **[victim_ossec.conf](./configs/victim_ossec.conf)** — конфигурация Wazuh Agent на целевом узле Victim-Web со сбором веб-логов контейнера DVWA в формате apache.
* **[victim_netplan.yaml](./configs/victim_netplan.yaml)** — сетевая конфигурация статической IP-адресации целевого веб-сервера Victim-Web.
