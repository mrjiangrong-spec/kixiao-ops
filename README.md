# kixiao-ops

kixiao.cn 个人域名运维工作台 —— 巡检脚本 + 看板页面。

## 项目结构

```
kixiao-ops/
├── src/
│   ├── automation/
│   │   └── site_check.py       # 三域巡检脚本（可访问性 / SSL 证书 / DNS）
│   ├── monitor-widget/
│   │   └── index.html          # 巡检结果看板（纯静态，数据内嵌）
│   └── ops-hub/
│       └── index.html          # 运维工作台（快捷入口 / 巡检清单 / 维护记录）
├── README.md
├── Makefile
└── .gitignore
```

## 覆盖域名

| 域名 | 用途 | 部署位置 |
|------|------|----------|
| `kixiao.cn` | 主站 | 腾讯云 COS（桶 kixiao-1462333285, ap-guangzhou） |
| `xuanpin.kixiao.cn` | 分销选品 | CloudBase（envId xuanpin-d7gm25wog1fe116dd） |
| `work.kixiao.cn` | 网格化站点查询 | CloudBase |

## 快速使用

```bash
# 手动跑一次巡检
make check
# 或
python src/automation/site_check.py
```

脚本输出三域的 HTTP 状态码、响应时间、SSL 证书剩余天数（分级：30/14/7 天）、DNS 解析记录。

## 定时任务

通过 WorkBuddy 定时任务每天 12:12（Asia/Shanghai）自动执行巡检并推送报告。

## 域名信息

- **注册商**：腾讯云
- **DNS 管理**：腾讯云 DNSPod
- **证书续期**：腾讯云 SSL 证书服务
- **域名到期**：2027-08-03（自动续费已开启）
