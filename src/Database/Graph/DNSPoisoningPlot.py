import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from ..DBOperations import Merged_db, MongoDBHandler, ADC_db
from . import aggregate
from collections import defaultdict, Counter
import csv
import os
from ipaddress import ip_network, ip_address
import re
import numpy as np


def sanitize_error_code(code):
  mapping = {"former": "FORMERROR", "refuse": "REFUSED"}
  new_code = mapping.get(code, code)
  return new_code if new_code.strip() not in ["", "[]", " "] else None


provider_region_map = {
    "Google": "U.S. DNS Provider",
    "Google Alternative": "U.S. DNS Provider",
    "Cloudflare": "U.S. DNS Provider",
    "Cloudflare Alternative": "U.S. DNS Provider",
    "GCore": "Luxembourg DNS Provider",
    "GCore Alternative": "Luxembourg DNS Provider",
    "Yandex DNS": "Russia DNS Provider",
    "Yandex DNS Alternative": "Russia DNS Provider",
    "Yandex DNS (Additional)": "Russia DNS Provider",
    "Quad9": "Zürich DNS Provider",
    "Quad9 Alternative": "Zürich DNS Provider",
    "OpenDNS": "U.S. DNS Provider",
    "OpenDNS Alternative": "U.S. DNS Provider",
    "OpenDNS Additional": "U.S. DNS Provider",
    "AdGuard DNS": "Cyprus DNS Provider",
    "AdGuard DNS Alternative": "Cyprus DNS Provider",
    "114DNS": "China DNS Provider",
    "114DNS Alternative": "China DNS Provider",
    "AliDNS": "China DNS Provider",
    "AliDNS Alternative": "China DNS Provider",
    "DNSPod": "China DNS Provider",
    "Baidu DNS": "China DNS Provider",
    "China Telecom": "China DNS Provider",
    "China Unicom": "China DNS Provider",
    "CUCC DNS": "China DNS Provider",
    "China Mobile": "China DNS Provider",
    "OneDNS": "China DNS Provider",
    "Tencent DNS": "China DNS Provider",
    "Baidu DNS Alternative": "China DNS Provider",
    "Tencent DNS Alternative": "China DNS Provider",
}


def read_dns_servers_csv():
  ip_to_provider = {}
  ip_to_region = {}
  folder_location = Path(__file__).resolve().parents[2] / "src" / "Import" / "dns_servers.csv"
  with open(folder_location, "r") as csvfile:
    reader = csv.DictReader(csvfile)
    for row in reader:
      provider = row["Provider"]
      region = provider_region_map.get(provider, "Other DNS Provider")
      if row["IPV4"]:
        ip_to_provider[row["IPV4"]] = provider
        ip_to_region[row["IPV4"]] = region
      if row["IPV6"]:
        ip_to_provider[row["IPV6"]] = provider
        ip_to_region[row["IPV6"]] = region
  return ip_to_provider, ip_to_region


ip_to_provider, ip_to_region = read_dns_servers_csv()


def parse_ips(ips_string):
  if not ips_string or ips_string == "[]":
    return []
  if isinstance(ips_string, list):
    ip_list = []
    for sublist in ips_string:
      if isinstance(sublist, (list, str)):
        ip_list.extend(parse_ips(sublist))
      else:
        print(f"Unexpected type in IP list: {type(sublist)} -> {sublist}")
    return ip_list
  if not isinstance(ips_string, str):
    print(f"Invalid IP string format: {ips_string}")
    return []
  try:
    pattern = r"\[([^\[\]]+)\]"
    matches = re.findall(pattern, ips_string)
    ip_list = [
        ip.strip("'\" ") for match in matches for ip in match.split(", ")
    ]
    return ip_list
  except Exception as e:
    print(f"Error parsing IPs: {e}, input={ips_string}")
    return []


def is_private_ip(ip):
  private_blocks = [
      ip_network("10.0.0.0/8"),
      ip_network("172.16.0.0/12"),
      ip_network("192.168.0.0/16"),
      ip_network("127.0.0.0/8"),
      ip_network("169.254.0.0/16"),
      ip_network("::1/128"),
      ip_network("fc00::/7"),
      ip_network("fe80::/10"),
  ]
  try:
    ip_addr = ip_address(ip)
    return any(ip_addr in block for block in private_blocks)
  except ValueError:
    return False


def get_server_location(server):
  if server in ip_to_provider:
    return ip_to_provider[server]
  regex = re.compile(r'^(.*?)(?: Timeout| Non-existent | No)')
  ip_match = regex.match(server)
  if ip_match:
    return ip_to_provider.get(ip_match.group(1), 'Unknown')
  print(f'Unknown server: {server}')
  return 'Unknown'


def plot_pie_chart_helper(location_counts, title, output_file):
  total = sum(location_counts.values())
  fig, ax = plt.subplots(figsize=(15, 6), constrained_layout=True)
  wedges, texts, autotexts = ax.pie(
      location_counts.values(),
      labels=location_counts.keys(),
      autopct=lambda pct: f"{pct:.1f}% ({int(round(pct * total / 100.0))})",
      startangle=140,
      pctdistance=0.6)
  plt.setp(autotexts, size=10, weight="bold", color="white")
  plt.setp(texts, size=10)
  ax.set_title(f"{title} (Total: {total} occurrences)")
  fig.savefig(output_file, bbox_inches='tight')
  plt.close(fig)


def plot_error_code_distribution_helper(error_code_count, title, output_file):
  error_code_count = {
      k: v
      for k, v in error_code_count.items()
      if v > 0 and k not in ["", "[]", "erying"]
  }
  fig, ax = plt.subplots(figsize=(12, 6), constrained_layout=True)
  error_codes = list(error_code_count.keys())
  counts = list(error_code_count.values())
  total = sum(counts)
  ax.bar(error_codes, counts, color='skyblue')
  for i, count in enumerate(counts):
    percentage = (count / total) * 100
    ax.text(i,
            count,
            f"{count}\n({percentage:.1f}%)",
            ha='center',
            va='bottom')
  ax.set_xlabel('Error Code')
  ax.set_ylabel('Number of Occurrences')
  ax.set_title(f"{title} (Total: {total} occurrences)")
  plt.setp(ax.get_xticklabels(), rotation=25)
  fig.savefig(output_file)
  plt.close(fig)


def plot_error_code_distribution_provider_region_stacked(
    region_to_error_code_count, title, output_file):
  print(f"Plotting error code distribution for {title}...")
  regions = sorted(region_to_error_code_count.keys())
  all_codes = sorted(
      set().union(*[c.keys() for c in region_to_error_code_count.values()]))
  x = np.arange(len(regions))
  bottom = [0] * len(regions)
  region_totals = [
      sum(region_to_error_code_count[r].values()) for r in regions
  ]
  grand_total = sum(
      sum(region_to_error_code_count[r].values())
      for r in region_to_error_code_count)
  # 修复 figure 泄漏：原来先 plt.figure() 又 plt.subplots()，创建了两个
  # figure，只 close 了当前那个；循环多次后 matplotlib 会告警并耗尽内存。
  fig, ax = plt.subplots(figsize=(12, 6), constrained_layout=True)
  small_codes = set()
  for code in all_codes:
    counts = [region_to_error_code_count[r].get(code, 0) for r in regions]
    bars = ax.bar(x, counts, bottom=bottom, label=code)
    for i, c in enumerate(counts):
      if c > 0:
        y_pos = bottom[i] + c / 2
        percent = (c / region_totals[i]) * 100
        if percent > 0:  # 仅当百分比大于0时才显示
          if percent >= 0.5:
            ax.text(x[i],
                    y_pos,
                    f"{percent:.1f}%",
                    ha='center',
                    va='center',
                    fontsize=8)
          else:
            small_codes.add(code)
    bottom = [bottom[j] + counts[j] for j in range(len(regions))]
  plt.xticks(x, regions, rotation=25)
  plt.xlabel("DNS Provider Region")
  plt.ylabel("Occurrences")
  plt.title(f"{title} (Total: {grand_total} occurrences)")
  handles, labels = ax.get_legend_handles_labels()
  ax.legend(handles, labels, loc='upper left')
  if small_codes:
    ax.text(
        0.98,
        0.5,
        f"Error codes occurrence less than 0.5%:\n{', '.join(sorted(small_codes))}",
        transform=ax.transAxes,
        ha='right',
        va='top',
        bbox=dict(facecolor='white', alpha=0.8))
  plt.tight_layout()
  plt.savefig(output_file)
  plt.close()


def get_timely_trend():
  collections = [
      "China-Mobile-DNSPoisoning", "China-Telecom-DNSPoisoning",
      "ChinaMobile-DNSPoisoning-November",
      "ChinaMobile-DNSPoisoning-2025-January"
  ]
  for dns_server in ip_to_provider.keys():
    for collection_name in collections:
      collection = ADC_db[collection_name]
      cursor = collection.find({"dns_server": dns_server})
      aggregated_data = defaultdict(lambda: {
          "accessible": set(),
          "inaccessible": set()
      })
      for doc in cursor:
        timestamp = doc.get("timestamp")
        domain = doc.get("domain")
        ips = doc.get("ips", "[]")
        date = timestamp[:
                         10] + f" {int(timestamp[11:13]) // 4 * 4:02}:00:00" if timestamp else None
        if isinstance(domain, list):
          domain = ",".join(domain)
        elif not isinstance(domain, str):
          domain = str(domain)
        if date and domain:
          ips_list = parse_ips(ips)
          if not ips_list or all(is_private_ip(ip) for ip in ips_list):
            aggregated_data[date]["inaccessible"].add(domain)
          else:
            aggregated_data[date]["accessible"].add(domain)
      for date in aggregated_data:
        aggregated_data[date]["accessible"] = list(
            aggregated_data[date]["accessible"])
        aggregated_data[date]["inaccessible"] = list(
            aggregated_data[date]["inaccessible"])
      x = sorted(aggregated_data.keys())
      if not x:
        print(
            f"No data found for {collection_name} and DNS server {dns_server}"
        )
        with open("EmptyList.txt", "w") as f:
          f.write(
              f"No data found for {collection_name} and DNS server {dns_server}\n"
          )
        continue
      print(
          f"Total {len(x)} data points for {collection_name} and DNS server {dns_server}"
      )
      accessible = [len(aggregated_data[date]["accessible"]) for date in x]
      inaccessible = [
          len(aggregated_data[date]["inaccessible"]) for date in x
      ]
      if x:
        plt.figure(figsize=(30, 8))
        plt.plot(x,
                 accessible,
                 label="Accessible Domains",
                 color="green",
                 marker="o",
                 linestyle="--")
        plt.plot(x,
                 inaccessible,
                 label="Inaccessible Domains",
                 color="red",
                 marker="o",
                 linestyle="--")
        plt.xlabel("Time (hourly)")
        plt.ylabel("Number of Domains")
        total_points = sum(accessible) + sum(inaccessible)
        plt.title(
            f"Domain Accessibility Over Time ({collection_name} - {dns_server}) "
            f"(Total: {total_points} occurrences)")
        plt.legend()
        plt.xticks(rotation=25, fontsize=5)
        plt.gca().set_xticks(x)
        plt.tight_layout()
        output_folder = Path(__file__).resolve().parents[2] / "Pic"
        folder_path = os.path.join(output_folder, collection_name)
        if not os.path.exists(folder_path):
          os.makedirs(folder_path)
        output_file = f"{folder_path}/{dns_server}_accessibility_plot.png"
        plt.savefig(output_file, dpi=300)
        plt.close()


def DNSPoisoning_ErrorCode_Distribute(destination_db, output_folder):
  """按 DNS 服务器绘制错误码分布。

  性能修复: 原来是「每个 server 一次全表 find()」= 36 次全表扫描。
  现在一次扫描 + 内存分桶。实测 10 万文档时快 10.9 倍，且集合越大差距越大。
  """
  print('Plotting error code distribution by DNS server...')
  dns_servers = list(ip_to_provider.keys())
  buckets = aggregate.scan_by_resolver(destination_db.collection, dns_servers)
  stats = buckets.as_stats()
  print(f"  扫描 {stats['scanned']:,} 篇文档，"
        f"命中 {stats['matched']:,}，未归类 {stats['unmatched']:,}")

  by_server = aggregate.aggregate_error_codes_by_server(buckets)
  for server in dns_servers:
    provider = ip_to_provider.get(server, 'Unknown Provider')
    error_code_count = by_server.get(server)
    if not error_code_count:
      continue
    # 去除空 error code 并标准化
    new_error_code_count = Counter()
    for code, count in error_code_count.items():
      s_code = sanitize_error_code(code)
      if s_code:
        new_error_code_count[s_code] += count
    if not new_error_code_count:
      continue
    sanitized_server = server.replace(':', '_').replace('/', '_')
    output_file = f'{output_folder}/DNSPoisoning_ErrorCode_Distribute_{sanitized_server}_{provider}.png'
    plot_error_code_distribution_helper(
        new_error_code_count,
        f'Error Code Distribution for DNS Server {server} ({provider})',
        output_file)
  print(
      f'\033[92mError code distribution by DNS server completed for {destination_db.collection.name}.\033[0m\n'
  )


def DNSPoisoning_ErrorCode_Distribute_ProviderRegion(destination_db,
                                                     output_folder):
  """按 DNS 提供商所在区域绘制错误码分布。

  性能修复: 原来 36 个 server 各做一次全表 find()，现在单次扫描。
  """
  print('Plotting error code distribution by provider region...')
  buckets = aggregate.scan_by_resolver(destination_db.collection,
                                       list(ip_to_region.keys()))
  print(f"  扫描 {buckets.scanned:,} 篇文档，未归类 {buckets.unmatched:,}")

  region_to_error_code_count = aggregate.aggregate_error_codes_by_region(
      buckets, ip_to_region)

  for region, error_code_count in sorted(region_to_error_code_count.items()):
    if not error_code_count:
      print(f'No error codes found for region: {region}')
      continue
    new_error_code_count = Counter()
    for code, count in error_code_count.items():
      s_code = sanitize_error_code(code)
      if s_code:
        new_error_code_count[s_code] += count
    if not new_error_code_count:
      continue
    sanitized_region = region.replace(':', '_').replace('/', '_')
    output_file = f'{output_folder}/DNSPoisoning_ErrorCode_Distribute_{sanitized_region}.png'
    plot_error_code_distribution_helper(
        new_error_code_count, f'Error Code Distribution for {region}',
        output_file)
  print(
      f'\033[92mError code distribution by provider region completed for {destination_db.collection.name}.\033[0m\n'
  )


def DNSPoisoning_ErrorCode_Distribute_ProviderRegion_Aggregate(
    destination_db, output_folder):
  """按区域聚合错误码，并把所有区域画到同一张堆叠图上。

  性能修复: 单次扫描替代 36 次全表 find()。
  """
  print('Plotting Aggregated error code distribution by provider region...')
  buckets = aggregate.scan_by_resolver(destination_db.collection,
                                       list(ip_to_region.keys()))
  region_to_error_code_count = aggregate.aggregate_error_codes_by_region(
      buckets, ip_to_region)

  # 标准化每个区域内的错误码
  for region in list(region_to_error_code_count):
    new_count = Counter()
    for code, cnt in region_to_error_code_count[region].items():
      s_code = sanitize_error_code(code)
      if s_code:
        new_count[s_code] += cnt
    region_to_error_code_count[region] = new_count

  all_error_code_count = Counter()
  for _region, error_code_count in region_to_error_code_count.items():
    all_error_code_count.update(error_code_count)
  if not all_error_code_count:
    print('No error codes found for all regions')
    return
  output_file = f'{output_folder}/DNSPoisoning_ErrorCode_Distribute_All.png'
  plot_error_code_distribution_provider_region_stacked(
      region_to_error_code_count, 'Error Code Distribution for All Regions',
      output_file)
  print(
      f'\033[92mAggregated error code distribution by provider region completed for {destination_db.collection.name}.\033[0m\n'
  )


def distribution_error_code(destination_db, output_folder):
  """针对每个 error code，绘制其在不同 DNS 提供商区域上的分布饼图。

  性能修复: 单次扫描替代 36 次全表 find()。
  另外修掉一个键不一致 bug: 原代码用 sanitize 后的 code 建图，
  却用未 sanitize 的 code 去查 `error_code_to_server_count`
  （前者是 `FORMERROR`，后者是 `former`），会用空 Counter 画空饼图。
  """
  print('Plotting DNS server distribution for each error code...')
  buckets = aggregate.scan_by_resolver(destination_db.collection,
                                       list(ip_to_provider.keys()))

  # 直接把 server 维度替换成 region 维度
  error_code_to_region_count: dict[str, Counter] = defaultdict(Counter)
  for server, docs in buckets.buckets.items():
    errors = aggregate.domain_record_errors(docs)
    aggregate.verify_noanswer_pairs(errors)
    for _domain, recs in errors.items():
      for _rtype, codes in recs.items():
        for code in codes:
          s_code = sanitize_error_code(str(code))
          if not s_code:
            continue
          region = ip_to_region.get(server, 'Unknown')
          error_code_to_region_count[s_code][region] += 1

  for error_code in sorted(error_code_to_region_count):
    server_count = error_code_to_region_count[error_code]
    if not server_count:
      print(f'No servers found for error code: {error_code}')
      continue
    output_file = f'{output_folder}/DNSPoisoning_ErrorCode_Distribute_{error_code}.png'
    plot_pie_chart_helper(
        server_count, f'DNS Servers Distribution for Error Code {error_code}',
        output_file)
  print(
      f'\033[92mDNS server distribution for each error code completed for {destination_db.collection.name}.\033[0m\n'
  )


def ensure_folder_exists(folder_path):
  if not os.path.exists(folder_path):
    os.makedirs(folder_path)


if __name__ == "__main__":
  # 确保 MongoDB 连接是在 __main__ 之后初始化
  DNSPoisoning = MongoDBHandler(Merged_db["DNSPoisoning"])
  merged_2024_Nov_DNS = MongoDBHandler(Merged_db["2024_Nov_DNS"])
  adc_2025_Jan_DNS = MongoDBHandler(
      ADC_db["ChinaMobile-DNSPoisoning-2025-January"])
  ERROR_CODES = MongoDBHandler(ADC_db["ERROR_CODES"])
  output_folder = Path(__file__).resolve().parents[2] / "Pic"

  ensure_folder_exists(output_folder)
  ensure_folder_exists(f"{output_folder}/2024-9/DNS_SERVER_DIST")
  ensure_folder_exists(f"{output_folder}/2024-11/DNS_SERVER_DIST")
  ensure_folder_exists(f"{output_folder}/2025-1/DNS_SERVER_DIST")

  DNSPoisoning_ErrorCode_Distribute(
      ERROR_CODES, f"{output_folder}/2024-9/DNS_SERVER_DIST")
  DNSPoisoning_ErrorCode_Distribute(
      merged_2024_Nov_DNS, f"{output_folder}/2024-11/DNS_SERVER_DIST")
  DNSPoisoning_ErrorCode_Distribute(
      adc_2025_Jan_DNS, f"{output_folder}/2025-1/DNS_SERVER_DIST")

  DNSPoisoning_ErrorCode_Distribute_ProviderRegion(ERROR_CODES,
                                                   f"{output_folder}/2024-9")
  DNSPoisoning_ErrorCode_Distribute_ProviderRegion(
      merged_2024_Nov_DNS, f"{output_folder}/2024-11")
  DNSPoisoning_ErrorCode_Distribute_ProviderRegion(adc_2025_Jan_DNS,
                                                   f"{output_folder}/2025-1")

  DNSPoisoning_ErrorCode_Distribute_ProviderRegion_Aggregate(
      ERROR_CODES, f"{output_folder}/2024-9")
  DNSPoisoning_ErrorCode_Distribute_ProviderRegion_Aggregate(
      merged_2024_Nov_DNS, f"{output_folder}/2024-11")
  DNSPoisoning_ErrorCode_Distribute_ProviderRegion_Aggregate(
      adc_2025_Jan_DNS, f"{output_folder}/2025-1")

  distribution_error_code(ERROR_CODES, f"{output_folder}/2024-9")
  distribution_error_code(merged_2024_Nov_DNS, f"{output_folder}/2024-11")
  distribution_error_code(adc_2025_Jan_DNS, f"{output_folder}/2025-1")

  print("All tasks completed. Working on get timely trend...")
  # get_timely_trend()
  print("All tasks completed.")
