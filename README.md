# MyNodeLibrary

一个只需要维护一个输入文件的个人节点库。

## 唯一输入位置

以后所有节点都粘贴到 `database/original/my-nodes.txt`。不同协议、不同来源、不同格式可以混合放在同一个文件中。支持 Karing `sn://config?`、`ulink://install/`、普通分享 URI、Base64 URI 订阅，以及 Clash/Mihomo、Sing-box、Stash 等 YAML/JSON 配置内容。多条独立链接每条单独一行；完整 YAML/JSON 或 Base64 订阅可整段粘贴。原始输入不会被脚本改写。

## 处理原则

- 只读取上面的唯一输入文件。
- 不测速、不筛选、不按地区或延迟删除手动收藏节点。
- 输出去重不影响原始输入。
- 支持 Shadowsocks、ShadowsocksR、VMess、VLESS、Trojan、TUIC、SOCKS、HTTP、Hysteria、Hysteria2、WireGuard、AnyTLS、Mieru，以及部分 SSH、ShadowTLS Sing-box outbound。
- 支持 Karing `sn://config?` 压缩配置、`ulink://install/` JSON 分享、标准 URI、Base64 URI、Clash/Mihomo YAML、Sing-box JSON。
- 能转换的节点进入 YAML/JSON；能识别但暂不支持转换的 URI 原文仍保留在 URI 输出和原始输入文件中，并写入 `unknown-index.txt` 提示。
- 自动构建失败不会清空或改写原始节点。

## 自动归档与复测

自动维护由 `.github/workflows/lifecycle.yml` 执行。上游 ruomeinode 每 15 分钟检查是否有新一轮结果；节点归档/复测安排在北京时间每天 **06:00、18:00**（UTC 22:00、10:00）。原来的唯一手动输入位置保持不变。

自动数据使用完全独立的目录，不会写入、覆盖或清空手动输入文件：

- `database/active/current.json`：最近一轮有效 `verified` 节点，日常订阅只从这里读取当前节点，不把历史档案重新塞回订阅。
- `database/archive/nodes.json`：永久历史档案，按节点配置指纹去重。
- `database/archive/protected.json`：收藏保护名单，填写 `nodes.json` 中对应节点的 `id` 到 `fingerprints` 数组；受保护节点不自动删除。
- `database/archive/backups/`：每次自动删除前备份被删除节点及原因。

复测时只有中国探针明确完成测试且 TCP 握手失败，才计入失效天数；海外 runner 的 sing-box 失败单独不作为删除证据。探针额度不足、探针离线、测试任务未运行、超时或其他不确定错误都不会当成节点失败。同一北京时间自然日最多计一次；成功复测会清零失败计数。连续 **5 个自然日**都有明确失败，且不在收藏保护名单中的节点，才会自动备份并删除。

每轮先检查上游 `stats.json` 与 `verified.json` 是否对应同一轮近期成功结果；上游降级、数据过期、节点数量不一致或没有新一轮结果时，本轮会中止，不更新当前订阅，也不累计失败天数。

## 输出

- `output/all.yaml`：Clash/Mihomo YAML
- `output/all.txt`：识别出的通用分享 URI
- `output/all-base64.txt`：通用 URI 的 Base64 订阅
- `output/all.json`：结构化节点清单（手动节点 + 当前自动 verified 节点）
- `output/karing/all.txt`：Karing 原始链接集合
- `output/karing/ulinks.txt`：Karing ulink 原始链接
- `output/unknown-index.txt`：未识别内容提示
- `output/subscription-status.txt`：本轮解析数量和各订阅文件用途；当标准 URI 数为 0 时，会明确说明 `all.txt` 与 `all-base64.txt` 为空属于正常情况。

## 订阅地址

- Clash/Mihomo：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all.yaml`
- URI TXT：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all.txt`
- Base64：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all-base64.txt`
- JSON：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all.json`
- Karing 原始链接：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/karing/all.txt`

## 更新方式

编辑唯一输入文件并提交后，GitHub Actions 自动重建输出；也可以在 Actions 页面手动运行 Build subscriptions。构建后先查看 `output/subscription-status.txt`，确认节点总数、标准 URI 数和 Karing 原始分享链接数。若标准 URI 数为 0，URI TXT/Base64 为空并不代表 Karing 节点丢失；Karing 客户端请使用 `output/karing/all.txt`。

> 仓库为 Public，节点订阅文件可被任何拿到链接的人读取；节点 URI 可能包含服务器地址、UUID、密码等信息。请只放入你确认可以公开分享的节点。
