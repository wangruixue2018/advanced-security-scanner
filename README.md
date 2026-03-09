# 🔒 Advanced Security Scanner

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.7+-blue.svg" alt="Python">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License">
  <img src="https://img.shields.io/badge/Version-2.0.0-orange.svg" alt="Version">
  <img src="https://img.shields.io/github/stars/wangruixue2018/advanced-security-scanner?style=social" alt="Stars">
</p>

<p align="center">
  <b>🔥 下一代安全扫描工具 - 快速、强大、易用 🔥</b>
</p>

<p align="center">
  <a href="#功能特性">功能特性</a> •
  <a href="#快速开始">快速开始</a> •
  <a href="#使用示例">使用示例</a> •
  <a href="#扫描报告">扫描报告</a> •
  <a href="#贡献">贡献</a>
</p>

---

## ✨ 功能特性

| 功能 | 描述 | 状态 |
|------|------|------|
| 🔌 **端口扫描** | 多线程端口扫描，支持服务识别 | ✅ |
| 🔐 **SSL/TLS检测** | 证书检查和协议版本分析 | ✅ |
| 🌐 **Web安全扫描** | HTTP头安全检查和信息泄露检测 | ✅ |
| 🔍 **目录爆破** | 多线程目录和文件发现 | ✅ |
| 📊 **报告生成** | JSON和Markdown格式报告 | ✅ |
| ⚡ **高性能** | 支持自定义线程数，快速扫描 | ✅ |

---

## 🚀 快速开始

### 安装

```bash
# 克隆仓库
git clone https://github.com/wangruixue2018/advanced-security-scanner.git
cd advanced-security-scanner

# 确保Python 3.7+已安装
python3 --version
```

### 基础使用

```bash
# 扫描目标端口
python3 scanner.py -t example.com

# 完整扫描
python3 scanner.py -t example.com --full

# 指定端口范围
python3 scanner.py -t 192.168.1.1 -p 1-65535 --threads 100
```

---

## 📖 使用示例

### 1️⃣ 端口扫描

```bash
# 扫描常用端口
python3 scanner.py -t target.com --port-scan

# 扫描全部端口
python3 scanner.py -t target.com -p 1-65535 --threads 100

# 扫描特定端口
python3 scanner.py -t target.com -p 22,80,443,3306,8080
```

### 2️⃣ Web安全扫描

```bash
# Web应用安全检测
python3 scanner.py -t target.com --web

# 检查安全头缺失
python3 scanner.py -t target.com --web --ssl
```

### 3️⃣ 目录爆破

```bash
# 发现隐藏目录
python3 scanner.py -t target.com --dir

# 完整扫描（端口+Web+SSL+目录）
python3 scanner.py -t target.com --full
```

---

## 📸 效果预览

```
╔══════════════════════════════════════════════════════════════╗
║           🔒 Advanced Security Scanner v2.0 🔒               ║
║                    高级安全扫描工具                           ║
╚══════════════════════════════════════════════════════════════╝

[10:30:15] [INFO] 🔌 开始端口扫描: example.com:1-1000
[10:30:18] [SUCCESS] ✅ 发现开放端口: 80 (HTTP)
[10:30:18] [SUCCESS] ✅ 发现开放端口: 443 (HTTPS)
[10:30:18] [SUCCESS] ✅ 发现开放端口: 22 (SSH)
[10:30:20] [INFO] 📊 端口扫描完成，发现 3 个开放端口

[10:30:20] [INFO] 🔐 开始SSL/TLS检测: example.com:443
[10:30:21] [SUCCESS] ✅ SSL证书信息:
[10:30:21] [INFO]    协议版本: TLSv1.3
[10:30:21] [INFO]    加密套件: TLS_AES_256_GCM_SHA384
[10:30:21] [INFO]    过期时间: Dec 31 23:59:59 2026 GMT

[10:30:21] [INFO] 🌐 开始Web扫描: http://example.com
[10:30:22] [SUCCESS] ✅ HTTP状态码: 200
[10:30:22] [WARNING] ⚠️  缺少安全头: X-Frame-Options
[10:30:22] [WARNING] ⚠️  缺少安全头: Content-Security-Policy
[10:30:22] [INFO] ℹ️  服务器信息: nginx/1.18.0

[10:30:25] [INFO] 📄 报告已保存: reports/security-scan-20260309-103025.json
[10:30:25] [INFO] 📄 Markdown报告: reports/security-scan-20260309-103025.md

╔══════════════════════════════════════════════════════════════╗
║                    ✅ 扫描完成!                               ║
╚══════════════════════════════════════════════════════════════╝
```

---

## 📊 扫描报告

扫描完成后会自动生成两种格式的报告：

### JSON 报告
```json
{
  "target": "example.com",
  "scan_time": "2026-03-09T10:30:25",
  "findings": [
    {
      "category": "Port Scan",
      "severity": "INFO",
      "title": "Open Port 80",
      "details": "Port 80 is open - Service: HTTP"
    }
  ]
}
```

### Markdown 报告
- 🟠 **HIGH** - 高风险漏洞
- 🟡 **MEDIUM** - 中风险问题
- 🟢 **LOW** - 低风险问题
- 🔵 **INFO** - 信息收集

---

## 🔧 命令行参数

```
🔒 Advanced Security Scanner - 高级安全扫描工具

可选参数:
  -h, --help            显示帮助信息
  -t, --target          扫描目标 (域名或IP) [必需]
  -p, --ports           扫描端口范围 (默认: 1-1000)
  --threads             扫描线程数 (默认: 50)
  --full                执行完整扫描
  --port-scan           端口扫描
  --web                 Web应用扫描
  --ssl                 SSL/TLS检测
  --dir                 目录爆破
  -o, --output          报告输出目录 (默认: reports)

示例:
  scanner.py -t example.com --full
  scanner.py -t 192.168.1.1 -p 1-65535
  scanner.py -t example.com --web --ssl
```

---

## 🛡️ 安全声明

⚠️ **本工具仅用于授权的安全测试和研究目的**

- ✅ 只扫描你拥有或获得明确授权的目标
- ✅ 遵守当地法律法规
- ✅ 负责任地披露发现的漏洞
- ❌ 禁止用于非法用途
- ❌ 禁止未经授权扫描他人系统

---

## 🎯 路线图

- [ ] 集成 Nuclei 漏洞扫描
- [ ] 添加 SQL 注入检测
- [ ] 支持 WebSocket 扫描
- [ ] 添加报告导出为 PDF
- [ ] 支持分布式扫描

---

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！

1. Fork 本项目
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 打开 Pull Request

---

## 📄 许可证

本项目采用 [MIT](LICENSE) 许可证开源。

---

## 💖 支持

如果这个项目对你有帮助，请给它一颗 ⭐️ Star！

[![Star History Chart](https://api.star-history.com/svg?repos=wangruixue2018/advanced-security-scanner&type=Date)](https://star-history.com/#wangruixue2018/advanced-security-scanner&Date)

---

## 📮 联系方式

- GitHub: [@wangruixue2018](https://github.com/wangruixue2018)
- Email: 1428581091@qq.com

---

<p align="center">
  <b>Made with ❤️ by wangruixue2018</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Security-First-red.svg" alt="Security">
  <img src="https://img.shields.io/badge/Open%20Source-❤️-brightgreen.svg" alt="Open Source">
</p>
