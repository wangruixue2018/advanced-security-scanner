#!/usr/bin/env python3
"""
🔒 Advanced Security Scanner - 高级安全扫描工具
作者: wangruixue2018
版本: 2.0.0

功能:
- 🌐 Web应用漏洞扫描
- 🔌 端口和服务扫描
- 🔐 SSL/TLS安全检测
- 📡 子域名枚举
- 🔍 目录爆破
- 🚨 漏洞报告生成
"""

import argparse
import subprocess
import json
import sys
import os
import socket
import ssl
import urllib.request
from urllib.parse import urlparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading

# 颜色输出
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

class SecurityScanner:
    def __init__(self, target, output_dir="reports"):
        self.target = target
        self.output_dir = output_dir
        self.results = {
            "target": target,
            "scan_time": datetime.now().isoformat(),
            "findings": []
        }
        self.lock = threading.Lock()
        
        # 创建输出目录
        os.makedirs(output_dir, exist_ok=True)
        
    def log(self, message, level="INFO"):
        """打印带颜色的日志"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        color_map = {
            "INFO": Colors.OKBLUE,
            "SUCCESS": Colors.OKGREEN,
            "WARNING": Colors.WARNING,
            "ERROR": Colors.FAIL,
            "CRITICAL": Colors.FAIL + Colors.BOLD
        }
        color = color_map.get(level, Colors.OKBLUE)
        print(f"{color}[{timestamp}] [{level}] {message}{Colors.ENDC}")
        
    def add_finding(self, category, severity, title, details):
        """添加扫描发现"""
        finding = {
            "category": category,
            "severity": severity,
            "title": title,
            "details": details,
            "timestamp": datetime.now().isoformat()
        }
        with self.lock:
            self.results["findings"].append(finding)
        
    def scan_ports(self, ports="1-1000", threads=50):
        """扫描开放端口"""
        self.log(f"🔌 开始端口扫描: {self.target}:{ports}", "INFO")
        
        open_ports = []
        target_ip = self._resolve_target()
        
        if not target_ip:
            self.log(f"❌ 无法解析目标: {self.target}", "ERROR")
            return open_ports
            
        port_list = self._parse_ports(ports)
        
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(self._check_port, target_ip, port): port 
                      for port in port_list}
            
            for future in as_completed(futures):
                port, is_open, service = future.result()
                if is_open:
                    open_ports.append((port, service))
                    self.log(f"✅ 发现开放端口: {port} ({service})", "SUCCESS")
                    self.add_finding("Port Scan", "INFO", f"Open Port {port}", 
                                   f"Port {port} is open - Service: {service}")
                    
        self.log(f"📊 端口扫描完成，发现 {len(open_ports)} 个开放端口", "INFO")
        return open_ports
    
    def _resolve_target(self):
        """解析目标域名/IP"""
        try:
            if self._is_ip(self.target):
                return self.target
            return socket.gethostbyname(self.target)
        except:
            return None
    
    def _is_ip(self, address):
        """检查是否为IP地址"""
        try:
            socket.inet_aton(address)
            return True
        except:
            return False
    
    def _parse_ports(self, ports_str):
        """解析端口字符串"""
        ports = []
        for part in ports_str.split(','):
            if '-' in part:
                start, end = map(int, part.split('-'))
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        return ports
    
    def _check_port(self, ip, port, timeout=1):
        """检查单个端口"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            
            if result == 0:
                service = self._get_service_name(port)
                return (port, True, service)
            return (port, False, None)
        except:
            return (port, False, None)
    
    def _get_service_name(self, port):
        """获取端口对应的服务名"""
        common_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
            443: "HTTPS", 3306: "MySQL", 3389: "RDP",
            5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Proxy"
        }
        return common_ports.get(port, "Unknown")
    
    def check_ssl(self, port=443):
        """检查SSL证书"""
        self.log(f"🔐 开始SSL/TLS检测: {self.target}:{port}", "INFO")
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.target, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # 检查证书过期时间
                    not_after = cert.get('notAfter')
                    subject = cert.get('subject')
                    issuer = cert.get('issuer')
                    
                    self.log(f"✅ SSL证书信息:", "SUCCESS")
                    self.log(f"   协议版本: {version}", "INFO")
                    self.log(f"   加密套件: {cipher[0]}", "INFO")
                    self.log(f"   过期时间: {not_after}", "INFO")
                    
                    # 检查SSL版本安全性
                    if version in ["TLSv1", "TLSv1.1"]:
                        self.log(f"⚠️  警告: 使用不安全的SSL版本 {version}", "WARNING")
                        self.add_finding("SSL/TLS", "HIGH", "Insecure SSL Version", 
                                       f"Server is using {version} which is considered insecure")
                    
                    self.add_finding("SSL/TLS", "INFO", "SSL Certificate", 
                                   f"Version: {version}, Cipher: {cipher[0]}, Expires: {not_after}")
                    
                    return {
                        "version": version,
                        "cipher": cipher[0],
                        "expires": not_after,
                        "subject": str(subject),
                        "issuer": str(issuer)
                    }
                    
        except Exception as e:
            self.log(f"❌ SSL检测失败: {e}", "ERROR")
            return None
    
    def web_scan(self, url=None):
        """Web应用基础扫描"""
        if not url:
            url = f"http://{self.target}"
        
        self.log(f"🌐 开始Web扫描: {url}", "INFO")
        
        findings = []
        
        # 检查HTTP响应头
        try:
            req = urllib.request.Request(url, method='HEAD')
            req.add_header('User-Agent', 'AdvancedSecurityScanner/2.0')
            
            with urllib.request.urlopen(req, timeout=10) as response:
                headers = dict(response.headers)
                status = response.getcode()
                
                self.log(f"✅ HTTP状态码: {status}", "SUCCESS")
                
                # 安全检查头
                security_headers = {
                    'X-Frame-Options': 'Clickjacking protection',
                    'X-XSS-Protection': 'XSS protection',
                    'X-Content-Type-Options': 'MIME sniffing protection',
                    'Content-Security-Policy': 'CSP protection',
                    'Strict-Transport-Security': 'HSTS'
                }
                
                for header, description in security_headers.items():
                    if header not in headers:
                        self.log(f"⚠️  缺少安全头: {header} ({description})", "WARNING")
                        self.add_finding("Web Security", "MEDIUM", f"Missing Security Header", 
                                       f"{header} is not set - {description}")
                        findings.append(f"Missing {header}")
                    else:
                        self.log(f"✅ 安全头已设置: {header}", "SUCCESS")
                
                # 检查服务器信息泄露
                server = headers.get('Server', '')
                if server:
                    self.log(f"ℹ️  服务器信息: {server}", "INFO")
                    self.add_finding("Web Security", "LOW", "Server Information Disclosure", 
                                   f"Server header reveals: {server}")
                
        except Exception as e:
            self.log(f"❌ Web扫描失败: {e}", "ERROR")
        
        return findings
    
    def directory_bruteforce(self, wordlist=None, extensions=None):
        """目录爆破"""
        if not wordlist:
            wordlist = self._get_default_wordlist()
        
        if not extensions:
            extensions = ['', '.php', '.asp', '.jsp', '.html', '.txt', '.bak']
        
        self.log(f"🔍 开始目录爆破: {self.target}", "INFO")
        
        found_paths = []
        base_url = f"http://{self.target}"
        
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = []
            for word in wordlist[:100]:  # 限制前100个
                for ext in extensions:
                    path = f"/{word}{ext}"
                    futures.append(executor.submit(self._check_path, base_url, path))
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    path, status = result
                    found_paths.append(result)
                    self.log(f"✅ 发现路径: {path} (HTTP {status})", "SUCCESS")
                    self.add_finding("Directory Bruteforce", "INFO", f"Found Path", 
                                   f"{path} returned HTTP {status}")
        
        self.log(f"📊 目录爆破完成，发现 {len(found_paths)} 个路径", "INFO")
        return found_paths
    
    def _check_path(self, base_url, path):
        """检查单个路径"""
        try:
            url = f"{base_url}{path}"
            req = urllib.request.Request(url, method='HEAD')
            req.add_header('User-Agent', 'AdvancedSecurityScanner/2.0')
            
            with urllib.request.urlopen(req, timeout=5) as response:
                status = response.getcode()
                if status in [200, 301, 302, 403]:
                    return (path, status)
        except:
            pass
        return None
    
    def _get_default_wordlist(self):
        """获取默认字典"""
        return [
            'admin', 'login', 'api', 'test', 'backup', 'config',
            'wp-admin', 'phpmyadmin', 'manager', 'console',
            'robots', 'sitemap', '.env', '.git', '.svn',
            'uploads', 'images', 'assets', 'static',
            'api/v1', 'api/v2', 'swagger', 'docs'
        ]
    
    def generate_report(self):
        """生成扫描报告"""
        report_file = os.path.join(
            self.output_dir, 
            f"security-scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
        )
        
        with open(report_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        # 生成Markdown报告
        md_file = report_file.replace('.json', '.md')
        self._generate_markdown_report(md_file)
        
        self.log(f"📄 报告已保存: {report_file}", "SUCCESS")
        self.log(f"📄 Markdown报告: {md_file}", "SUCCESS")
        
        return report_file
    
    def _generate_markdown_report(self, filename):
        """生成Markdown格式报告"""
        with open(filename, 'w') as f:
            f.write(f"# 🔒 安全扫描报告\n\n")
            f.write(f"**目标:** {self.target}\n\n")
            f.write(f"**扫描时间:** {self.results['scan_time']}\n\n")
            f.write(f"**发现数量:** {len(self.results['findings'])}\n\n")
            f.write("---\n\n")
            
            # 按严重程度分组
            severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
            for severity in severity_order:
                findings = [f for f in self.results['findings'] if f['severity'] == severity]
                if findings:
                    emoji = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢', 'INFO': '🔵'}[severity]
                    f.write(f"## {emoji} {severity} ({len(findings)})\n\n")
                    
                    for finding in findings:
                        f.write(f"### {finding['title']}\n")
                        f.write(f"- **类别:** {finding['category']}\n")
                        f.write(f"- **详情:** {finding['details']}\n")
                        f.write(f"- **时间:** {finding['timestamp']}\n\n")
            
            f.write("---\n\n")
            f.write("*Generated by Advanced Security Scanner v2.0*\n")


def main():
    parser = argparse.ArgumentParser(
        description='🔒 Advanced Security Scanner - 高级安全扫描工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s -t example.com --full
  %(prog)s -t 192.168.1.1 -p 1-65535
  %(prog)s -t example.com --web --ssl
        """
    )
    
    parser.add_argument('-t', '--target', required=True, help='扫描目标 (域名或IP)')
    parser.add_argument('-p', '--ports', default='1-1000', help='扫描端口范围 (默认: 1-1000)')
    parser.add_argument('--threads', type=int, default=50, help='扫描线程数 (默认: 50)')
    parser.add_argument('--full', action='store_true', help='执行完整扫描')
    parser.add_argument('--port-scan', action='store_true', help='端口扫描')
    parser.add_argument('--web', action='store_true', help='Web应用扫描')
    parser.add_argument('--ssl', action='store_true', help='SSL/TLS检测')
    parser.add_argument('--dir', action='store_true', help='目录爆破')
    parser.add_argument('-o', '--output', default='reports', help='报告输出目录')
    
    args = parser.parse_args()
    
    print(f"""
{Colors.BOLD}{Colors.OKCYAN}
╔══════════════════════════════════════════════════════════════╗
║           🔒 Advanced Security Scanner v2.0 🔒               ║
║                    高级安全扫描工具                           ║
╚══════════════════════════════════════════════════════════════╝
{Colors.ENDC}
    """)
    
    scanner = SecurityScanner(args.target, args.output)
    
    # 如果没有指定具体扫描类型，执行端口扫描
    if not any([args.port_scan, args.web, args.ssl, args.dir, args.full]):
        args.port_scan = True
    
    # 完整扫描模式
    if args.full:
        args.port_scan = True
        args.web = True
        args.ssl = True
        args.dir = True
    
    # 执行扫描
    if args.port_scan:
        scanner.scan_ports(args.ports, args.threads)
    
    if args.web:
        scanner.web_scan()
    
    if args.ssl:
        scanner.check_ssl()
    
    if args.dir:
        scanner.directory_bruteforce()
    
    # 生成报告
    scanner.generate_report()
    
    print(f"""
{Colors.BOLD}{Colors.OKGREEN}
╔══════════════════════════════════════════════════════════════╗
║                    ✅ 扫描完成!                               ║
╚══════════════════════════════════════════════════════════════╝
{Colors.ENDC}
    """)


if __name__ == "__main__":
    main()
