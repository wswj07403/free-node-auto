# Free Node Auto

公开节点收集与 v2rayN Base64 订阅自动生成项目。

## 自动化目标

- 每 6 小时由 GitHub Actions 执行；
- 从 `sources.txt` 中列出的公开订阅源收集节点；
- 当前解析 VLESS、VMess、Trojan、Shadowsocks；
- 通过 Xray Core 启动本地 SOCKS 入站，并使用 curl 经代理访问 HTTPS 测试地址；
- 去重、按实测耗时排序，输出 Base64 订阅。

## v2rayN 订阅地址

工作流首次成功运行并提交 `nodes.txt` 后，可在 v2rayN 中添加：

`https://raw.githubusercontent.com/wswj07403/free-node-auto/main/nodes.txt`

更新频率：每 6 小时。也可在 GitHub 的 Actions 页面手动运行 **Update proxy subscription**。

## 注意事项

- 公开仓库中的脚本、来源列表和生成订阅均对所有人可见。
- 免费节点由未知第三方运营；运营者可能观察经过节点的连接元数据。不要通过这些节点登录银行、邮箱或处理敏感信息。
- 测试从 GitHub Actions 的云端运行器发起，结果不代表你所在网络一定可用。
- 当前测试器只处理 VLESS、VMess、Trojan、Shadowsocks 的常见 TCP/WS/gRPC 与 TLS/Reality 配置；不支持的协议会跳过。复杂或非标准配置也可能无法解析。
- 每轮最多测试 250 个候选节点，单节点 HTTPS 测试最多 8 秒。若没有节点通过测试，工作流会失败并保留上次发布的订阅。
- 上游公开源可能失效、变更格式或包含不可信配置；请审阅来源并谨慎使用。

## 本地运行

需要 Python 3.12、Xray Core 和 curl：

```bash
python scripts/build_subscription.py --sources sources.txt --output dist/nodes.txt --xray xray
```
