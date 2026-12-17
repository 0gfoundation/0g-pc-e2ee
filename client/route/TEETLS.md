# Gateway 与 TeeTLS 线路

## 配置

Router server 和 worker 共用同一份 Supply Line 配置。在目标线路中添加 `"tee_enabled": true`，并用 TeeTLS Shell 的根地址作为 `base_url`。此路径支持聊天和同步图片生成。异步图片和图片编辑不参与线路密封候选。等待 worker 同步完成，在路由预览中确认候选包含 `tee_enabled`、线路地址、端点和预期的厂商标识。该字段仅表示路由能力。

Gateway 使用 Router 模式，开启 `ZG_GATEWAY_ATTEST=true` 和 `ZG_GATEWAY_VERIFY_RESPONSES=true`。将 `ZG_GATEWAY_TEETLS_LINES_FILE` 指向只读 JSON 文件。未配置时 Gateway 的密封候选仍排除 Supply Line。示例中的占位符必须替换为独立核准的值。

```json
[
  {
    "address": "0x00000000<32 hex>",
    "endpoint": "https://line.example.com",
    "proof_env": "TEETLS_PROOF_TOKEN",
    "mrtd": "<96 hex>",
    "rtmr1": "<96 hex>",
    "rtmr2": "<96 hex>",
    "compose_sha256": "<64 hex>",
    "vendors": {
      "vendor-a": ["<64 hex>", "<64 hex>"],
      "vendor-b": ["<64 hex>"]
    },
    "default_vendor": "vendor-a"
  }
]
```

- `address` 取 Router 对线路名称生成的合成地址。端点必须完全一致，不含路径或末尾斜线。仅在隔离的开发隧道内使用 `"dev_http": true` 允许 HTTP。禁止跟随重定向。
- `proof_env` 是 Gateway 读取凭据的环境变量名。对应 Shell 的 `Line.ProofEnv` 指定的只读令牌，至少 32 字节。推理和账单令牌由 Router 单独持有。
- 升级前删除旧配置中的 `signer` 字段。Gateway 会拒绝含有未知字段的配置。符合线路和度量策略的新实例可以使用自己的签名密钥，无需更新地址白名单。
- 度量、启动清单及叶证书的 SHA-256 指纹使用小写十六进制，无前缀。按实际厂商标识配置指纹，换证时先加入新指纹，再移除旧值。配置变动需要重启 Gateway。
- `default_vendor` 可选。仅当无厂商标识的模型明确对应固定厂商时填写。省略后只接受能匹配厂商的候选。线路可以配置多个厂商。
- TeeTLS 采用本地信任配置，无需链上服务注册。保留其他 Broker 原有链上验证设置。要求密封的调用传入 `X-0G-Encrypted-Transit: required`，不要为此类请求允许明文回退。

## 验证和计费

Gateway 按线路隔离 Quote 缓存。首次获取和刷新时，Gateway 先验证 DCAP、撤销信息、MRTD、RTMR1、RTMR2 和启动清单哈希，再用 Quote 的 `report_data` 中的签名地址核对 `ZG-Quote-Signature`，确认响应绑定能力后才缓存密钥。签名地址与加密公钥来自同一份 Quote。已发出的请求沿用发送时的签名地址。

Gateway 将密封请求经 Router 转发，直接向已配置的 Shell 请求 `GET /v1/signature/{key}`。每次对照请求与响应的密文摘要验证主签名，并验证绑定相同摘要、厂商及叶证书指纹的路由签名。

证书指纹标识 TLS 对端。单次调用与该对端的关联依赖受信任的 Shell 和 Egress 实现。Dev CVM 手动启动容器时，启动清单不能证明后加的二进制版本。正式环境应核准包含实际工作负载的部署及其度量。

Router 在 Gateway 取回响应证明之前已记录上游消耗。预览中的能力标记和账单中的 `trust_mode=verified` 均不能替代逐请求验签结论。返回证明错误时，普通请求失败，流式可能已经交付部分内容。流式调用方需要处理错误事件并确认成功结束，不能只看 HTTP 状态。

## Dev 检查记录（移除固定签名地址之前）

本地 Gateway、Router server、worker、MySQL 经隔离隧道接入 Dev CVM 的 Shell、New API 和 Egress。使用真实中转站的 qwen-flash，链上列表为空的本地模拟服务。普通和 SSE 请求均能解密并完成验签。错误签名者或 MRTD 导致推理前拒绝。改动厂商标识导致普通响应 502，改动指纹导致流末尾返回错误。两种响应验签失败均保留上游费用。没有测试真实链上注册、生产镜像或原生多厂商。
