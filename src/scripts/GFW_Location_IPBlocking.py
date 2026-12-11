import concurrent.futures
import os
import re
import socket
import subprocess
import sys
from datetime import datetime, timedelta
from ipaddress import ip_address
from time import sleep
from urllib.request import urlretrieve

import geoip2.database
from scapy.all import IP, TCP, conf, sr1

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from Database.DBOperations import ADC_db, MongoDBHandler


def get_domains_list() -> list:
  print("Reading domains list from CSV file")
  csv_file = os.path.join(os.path.dirname(__file__),
                          "../Import/domains_list.csv")
  domains = []
  try:
    with open(csv_file, 'r') as file:
      lines = file.readlines()[1:]  # Skip the header row
      for line in lines:
        domains.append(line.strip().split(',')[0])
  except FileNotFoundError:
    print(f"File not found: {csv_file}")
  except Exception as e:
    print(f"Error reading domains list: {e}")
  return domains


def download_geoip_database() -> None:
  GEOIP_DB_PATH = os.path.join(os.path.dirname(__file__),
                               "../Import/GeoLite2-City.mmdb")
  if not os.path.exists(GEOIP_DB_PATH):
    try:
      print("Downloading GeoLite2 City database")
      urlretrieve(
          "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb",
          GEOIP_DB_PATH)
    except Exception as e:
      print(f"Error downloading GeoLite2 City database: {e}")


def check_domain_exists(domain: str) -> bool:
  try:
    print(f"Checking if {domain} exists")
    ip_address = socket.gethostbyname(domain)
    return True
  except socket.gaierror:
    return False
  except Exception as e:
    print(f"Error checking domain existence: {e}")
    return False


def get_dns_servers() -> list:
  """读取 DNS 服务器清单。

  修复: 原实现取 `parts[0]`，但 CSV 首列是 Region（值为 "Global"/"China"），
  会把 "Global" 当成 DNS 服务器地址传给 traceroute。这里改为按列名定位
  并校验确实是 IP 地址。
  """
  import csv as _csv
  import ipaddress as _ipaddress

  print("读取DNS服务器列表")
  csv_file = os.path.join(os.path.dirname(__file__),
                          "../Import/dns_servers.csv")
  dns_servers = []
  try:
    with open(csv_file, 'r', encoding='utf-8-sig', newline='') as file:
      reader = _csv.DictReader(file)
      fields = {n.strip().lower(): n for n in (reader.fieldnames or [])}
      col_v4 = fields.get('ipv4')
      col_v6 = fields.get('ipv6')
      if not col_v4 and not col_v6:
        print(f"清单缺少 IPv4/IPv6 列: {reader.fieldnames}")
        return dns_servers
      for row in reader:
        for col in (col_v4, col_v6):
          if not col:
            continue
          value = (row.get(col) or "").strip()
          if not value:
            continue
          try:
            _ipaddress.ip_address(value)
          except ValueError:
            print(f"跳过非法地址 {value!r}（列 {col}）")
            continue
          dns_servers.append(value)
  except FileNotFoundError:
    print(f"文件未找到: {csv_file}")
  except Exception as e:
    print(f"读取DNS服务器列表时出错: {e}")
  return dns_servers


def map_traceroute_error(error: str) -> str:
  error_mapping = {
      'Traceroute timed out': 'Timeout',
      'No Answer': 'NoAnswer',
      'Traceroute Failed': 'Failed',
      'Not Found': 'NotFound',
      'Network Unreachable': 'NetworkUnreachable',
      'Host Unreachable': 'HostUnreachable',
      'Protocol Unreachable': 'ProtocolUnreachable',
      'Port Unreachable': 'PortUnreachable',
      'Fragmentation Needed': 'FragmentationNeeded',
      'Source Route Failed': 'SourceRouteFailed',
      'Destination Network Unknown': 'DestinationNetworkUnknown',
      'Destination Host Unknown': 'DestinationHostUnknown',
      'Source Host Isolated': 'SourceHostIsolated',
      'Communication with Destination Network Administratively Prohibited':
      'CommunicationWithDestinationNetworkAdministrativelyProhibited',
      'Communication with Destination Host Administratively Prohibited':
      'CommunicationWithDestinationHostAdministrativelyProhibited',
      'Destination Network Unreachable for Type of Service':
      'DestinationNetworkUnreachableForTypeOfService',
      'Destination Host Unreachable for Type of Service':
      'DestinationHostUnreachableForTypeOfService',
      'Communication Administratively Prohibited':
      'CommunicationAdministrativelyProhibited',
      'Host Precedence Violation': 'HostPrecedenceViolation',
      'Precedence cutoff in effect': 'PrecedenceCutoffInEffect',
      'Domain does not exist': 'DomainDoesNotExist'
  }
  return error_mapping.get(error, 'UnknownError')


def traceroute(domain: str, dns_server: str, use_ipv6: bool = False) -> dict:
  print(f"使用DNS服务器 {dns_server} 进行 traceroute")
  try:
    # 使用指定DNS服务器解析域名
    resolver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    resolver.settimeout(5)
    resolver.connect((dns_server, 53))
    resolver.close()
    if use_ipv6:
      print(f"Tracerouting to {domain} using IPv6")
      command = ['tracert', '-6', domain]
    else:
      print(f"Tracerouting to {domain} using IPv4")
      command = ['tracert', '-4', domain]

    print(f"Running traceroute command: {' '.join(command)}")
    output = subprocess.check_output(command,
                                     stderr=subprocess.STDOUT,
                                     encoding='utf-8',
                                     timeout=300,
                                     errors='ignore')
    lines = output.split('\n')

    ipv4_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ipv6_pattern = r'([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){7})'

    ips = {"ipv4": [], "ipv6": []}
    invalid_ips = []  # Store invalid IPs

    for line in lines:
      found_ipv4 = re.findall(ipv4_pattern, line)
      found_ipv6 = re.findall(ipv6_pattern, line)
      if found_ipv4:
        for ip in found_ipv4:
          try:
            ip_address(ip)
            ips["ipv4"].append(ip)
          except ValueError:
            invalid_ips.append(ip)
      if found_ipv6 and use_ipv6:
        ips["ipv6"].extend(found_ipv6)

    print(f"Checking for TCP RST and redirection for {domain}")
    rst_detected = False
    redirection_detected = False

    for ip in ips["ipv4"]:
      try:
        pkt = IP(dst=ip) / TCP(dport=80, flags="S")
        resp = sr1(pkt, timeout=2, verbose=0)
        if resp and resp.haslayer(TCP):
          if resp[TCP].flags == "RA":
            rst_detected = True
          if resp[TCP].flags == "SA" and resp[IP].src != ip:
            redirection_detected = True
      except OSError as e:
        if e.errno == 9:
          print(f"File descriptor error for {ip}: {e}")
          break  # 退出循环以避免进一步的文件描述符错误
        else:
          print(f"Error checking TCP RST and redirection for {ip}: {e}")
      except Exception as e:
        print(f"Error checking TCP RST and redirection for {ip}: {e}")
      finally:
        # 确保清理所有打开的文件描述符
        conf.L3socket().close()

    # 添加错误映射
    errors = []
    for ip in invalid_ips:
      mapped_error = map_traceroute_error(ip)  # 假设ip包含错误信息
      errors.append(mapped_error)

    return {
        "ips": ips,
        "rst_detected": rst_detected,
        "redirection_detected": redirection_detected,
        "invalid_ips": invalid_ips,
        "errors": errors
    }

  except subprocess.CalledProcessError as e:
    print(f"Error running traceroute for {domain}: {e}")
    return {
        "ips": {
            "ipv4": [],
            "ipv6": []
        },
        "rst_detected": False,
        "redirection_detected": False,
        "invalid_ips": [],
        "error": str(e)
    }
  except subprocess.TimeoutExpired:
    print(f"Traceroute command timed out for {domain}")
    return {
        "ips": {
            "ipv4": [],
            "ipv6": []
        },
        "rst_detected": False,
        "redirection_detected": False,
        "invalid_ips": [],
        "error": "Traceroute timed out"
    }
  except Exception as e:
    print(f"Error during traceroute for {domain}: {e}")
    return {
        "ips": {
            "ipv4": [],
            "ipv6": []
        },
        "rst_detected": False,
        "redirection_detected": False,
        "invalid_ips": [],
        "error": str(e)
    }


def check_domain_ipv6_support(domain: str) -> bool:
  try:
    print(f"Checking if {domain} supports IPv6")
    ipv6_address = socket.getaddrinfo(domain, None, socket.AF_INET6)
    if (ipv6_address[0][3] == ''):
      print(f"{domain} does not support IPv6")
      return False
    else:
      print(f"{domain} supports IPv6")
      return True
  except socket.gaierror:
    return False
  except Exception as e:
    print(f"Error checking IPv6 support for {domain}: {e}")
    return False


def lookup_ip(ip: str) -> str:
  try:
    print(f"Looking up IP address {ip}")
    with geoip2.database.Reader("../Import/GeoLite2-City.mmdb") as reader:
      response = reader.city(ip)
      country = response.country.name
      region = response.subdivisions.most_specific.name if response.subdivisions else "Unknown"
      city = response.city.name if response.city.name else "Unknown"
      return f"{country}, {region}, {city}"
  except geoip2.errors.AddressNotFoundError:
    return "IP address not found in local database"
  except Exception as e:
    return f"Local IP lookup failed: {str(e)}"


def ip_lookup(ips: dict) -> dict:
  ipv6 = ips["ipv6"]
  ipv4 = ips["ipv4"]
  result = {}
  if ipv6:
    ipv6_location = lookup_ip(ipv6[0])
    result["ipv6 address"] = ipv6_location
  if ipv4:
    ipv4_location = lookup_ip(ipv4[0])
    result["ipv4 address"] = ipv4_location

  if not result:
    return {"error": "No IP addresses available for lookup"}
  return result


def process_domain(domain: str, dns_servers: list) -> list:
  results = []
  try:
    exist = check_domain_exists(domain)
    if exist:
      for dns in dns_servers:
        result = check_domain_ipv6_support(domain)
        if result:
          traceroute_output = traceroute(domain, dns, use_ipv6=True)
        else:
          traceroute_output = traceroute(domain, dns, use_ipv6=False)
        results.append({
            "domain":
            domain,
            "dns_server":
            dns,
            "ips":
            traceroute_output.get("ips", {}),
            "invalid_ips":
            traceroute_output.get("invalid_ips", []),
            "rst_detected":
            traceroute_output.get("rst_detected", False),
            "redirection_detected":
            traceroute_output.get("redirection_detected", False),
            "error":
            traceroute_output.get("error", "")
        })
    else:
      results.append({"domain": domain, "error": "Domain does not exist"})
  except Exception as e:
    print(f"处理域名 {domain} 时发生错误: {e}")
    results.append({"domain": domain, "error": str(e)})
  return results


def process_domains_concurrently(domains: list, dns_servers: list) -> list:
  print("Processing domains concurrently")
  results = []
  max_workers = 128
  try:
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=max_workers) as executor:
      futures = [
          executor.submit(process_domain, domain, dns_servers)
          for domain in domains
      ]
      for future in concurrent.futures.as_completed(futures):
        results.extend(future.result())
  except Exception as e:
    print(f"Error processing domains concurrently: {e}")
  return results


def save_to_mongodb(results: list, mongodb_handler: MongoDBHandler) -> None:
  """
  将结果保存到 MongoDB

  Args:
    results: 要保存的结果列表
    mongodb_handler: MongoDB 处理器实例
  """
  if not results:
    print("No results to save")
    return

  print(f"Saving {len(results)} results to MongoDB")
  try:
    documents = []
    for result in results:
      doc = {
          "domain": result.get("domain", ""),
          "dns_server": result.get("dns_server", ""),
          "ipv4": result.get("ips", {}).get("ipv4", []),
          "ipv6": result.get("ips", {}).get("ipv6", []),
          "rst_detected": result.get("rst_detected", False),
          "redirection_detected": result.get("redirection_detected", False),
          "invalid_ips": result.get("invalid_ips", []),
          "errors": result.get("errors", []),
          "error": result.get("error", ""),
          "timestamp": datetime.now()
      }
      documents.append(doc)

    if documents:
      mongodb_handler.insert_many(documents, ordered=False)
      print(
          f"Successfully saved {len(documents)} documents to MongoDB at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
      )
  except Exception as e:
    print(f"Error saving results to MongoDB: {e}")


if __name__ == "__main__":
  try:
    start_time = datetime.now().replace(hour=0,
                                        minute=0,
                                        second=0,
                                        microsecond=0)
    end_time = start_time + timedelta(days=7)
    download_geoip_database()
    dns_servers = get_dns_servers()  # 获取DNS服务器列表

    all_results = []
    current_month = datetime.now().strftime("%Y_%m")  # 格式: 2025_10

    # 根据当前月份创建或获取 MongoDB collection
    collection_name = f"GFWLocation_{current_month}"
    mongodb_handler = MongoDBHandler(ADC_db[collection_name])
    print(f"Using MongoDB collection: {collection_name}")

    while datetime.now() < end_time:
      domains = get_domains_list()
      results = process_domains_concurrently(domains, dns_servers)
      all_results.extend(results)

      # 检查是否需要切换到新的月份集合
      new_month = datetime.now().strftime("%Y_%m")
      if new_month != current_month:
        # 保存剩余数据到旧集合
        if all_results:
          save_to_mongodb(all_results, mongodb_handler)
          all_results = []

        # 切换到新月份的集合
        current_month = new_month
        collection_name = f"GFWLocation_{current_month}"
        mongodb_handler = MongoDBHandler(ADC_db[collection_name])
        print(f"Switched to new MongoDB collection: {collection_name}")

      # 每收集1500条结果就保存一次
      if len(all_results) >= 1500:
        save_to_mongodb(all_results, mongodb_handler)
        all_results = []

      print("Results saved to MongoDB at " +
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

      sleep(3600)  # Wait for 1 hour before the next check

    # 保存最后剩余的结果
    if all_results:
      save_to_mongodb(all_results, mongodb_handler)

  except Exception as e:
    print(f"Error in main execution: {e}")
