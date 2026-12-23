# MyNodeLibrary

个人节点收藏与订阅生成项目。**唯一手动输入位置**：`database/original/my-nodes.txt`。

## 输入与协议

可混合粘贴普通分享 URI、Base64 URI 订阅、Clash/Mihomo YAML、Sing-box JSON，以及 Karing 的 `sn://config?`、`ulink://install/` 分享格式。支持解析/转换的协议包括 Shadowsocks、ShadowsocksR、VMess、VLESS、Trojan、TUIC、SOCKS、HTTP、Hysteria、Hysteria2、WireGuard、AnyTLS、Mieru；也识别部分 SSH、ShadowTLS 等 Sing-box outbound。不能转换的内容会保留在原始输入并列入 unknown-index，不静默丢弃。

本项目不按地区、延迟或速度筛掉手动收藏节点。去重和输出生成不会改写原始输入。

## 数据分区

- `database/original/my-nodes.txt`：唯一手动输入文件，原样保留。
- `database/active/current.json`：最近一轮有效上游 verified 节点。
- `database/archive/nodes.json`：自动节点永久档案，按指纹去重。
- `database/archive/protected.json`：收藏保护指纹；保护节点不自动删除。
- `database/archive/backups/`：自动清理前的备份。

历史档案连续 **5 个自然日**明确复测失败才可清理；探针故障、任务未运行、超时、无有效结果均不算失败；成功复测会清零失败计数。同一北京时间自然日最多记一次明确失败。自动归档与手动输入相互独立。

## 自动更新

- 上游 ruomeinode 每 15 分钟检查是否出现新一轮有效结果。
- 节点归档/复测的定时窗口为北京时间每天 **06:00 和 18:00**（UTC 22:00 和 10:00）。
- 上游结果过期、降级或数据不一致时，本轮应中止，不更新当前订阅，也不累计失败天数。

## 输出

- `output/all.yaml`：Clash/Mihomo YAML
- `output/all.txt`：通用分享 URI
- `output/all-base64.txt`：Base64 URI 订阅
- `output/all.json`：结构化节点清单
- `output/karing/all.txt`：Karing 原始链接
- `output/karing/ulinks.txt`：Karing ulink
- `output/unknown-index.txt`：无法转换内容索引

订阅地址（仓库设为私有时，客户端需要使用可访问的原始文件地址或其他私有订阅分发方式）：

- YAML：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all.yaml`
- URI：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all.txt`
- Base64：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all-base64.txt`
- JSON：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/all.json`
- Karing：`https://raw.githubusercontent.com/zhangruomei9521/MyNodeLibrary/main/output/karing/all.txt`

## 安全提醒

节点 URI 可能包含服务器地址、UUID、密码或密钥。仓库当前为 Public；在改为 Private 前，不应提交真实节点文件、生成的订阅文件或包含节点凭据的归档。