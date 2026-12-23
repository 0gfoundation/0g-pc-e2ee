# Gateway 与 TeeTLS 线路

## 配置

Router server 和 worker 共用同一份 Supply Line 配置。在目标线路中添加 `"tee_enabled": true`，并用 TeeTLS Shell 的根地址作为 `base_url`。当前 TeeTLS 只开放同步业务（包括流式输出）。Gateway 可密封 Chat、Messages、同步图片生成、语音转写、Embedding 和 Decisions，实际可用范围以线路发布的模型和接口为准。当前八渠道预览配置仅提供 Chat Completions。图片编辑、视频和 TTS 不参与密封候选。Embedding 和 Decisions 还需要 Router 开启对应接口并配置可用渠道。等待 worker 同步完成，在路由预览中确认候选包含 `tee_enabled`、线路地址、端点和预期的厂商标识。该字段仅表示路由能力。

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
    }
  }
]
```

- `address` 取 Router 对线路名称生成的合成地址。端点必须完全一致，不含路径或末尾斜线。Router 和 Gateway 访问 Shell 都必须使用 HTTPS。禁止跟随重定向。
- `proof_env` 是 Gateway 读取凭据的环境变量名。对应 Shell 的 `Line.ProofEnv` 指定的只读令牌，至少 32 字节。推理和账单令牌由 Router 单独持有。
- 升级前删除旧配置中的 `signer` 字段。Gateway 会拒绝含有未知字段的配置。符合线路和度量策略的新实例可以使用自己的签名密钥，无需更新地址白名单。
- 度量、启动清单及叶证书的 SHA-256 指纹使用小写十六进制，无前缀。按实际厂商标识配置指纹，换证时先加入新指纹，再移除旧值。配置变动需要重启 Gateway。
- `default_vendor` 默认留空。只在单厂商线路使用裸模型名时填写。多厂商线路必须省略该字段，并为密封模型配置 `模型@厂商` 别名。缺少厂商身份的候选会在请求发出前被过滤。
- TeeTLS 采用本地信任配置，无需链上服务注册。保留其他 Broker 原有链上验证设置。强制注册表审批的 `PROVIDER_ENFORCE=true` 与链下线路不兼容，同时配置会导致启动失败。要求密封的调用传入 `X-0G-Encrypted-Transit: required`，不要为此类请求允许明文回退。

## Quote 预热

沿用 `ZG_GATEWAY_WARM`，默认关闭。仅使用 TeeTLS 线路时，在以上配置基础上启用预热即可，`ZG_GATEWAY_ONCHAIN` 和 `ZG_GATEWAY_ONCHAIN_ENFORCE` 均可保持默认关闭。无需链上登记、链上 RPC 或从 Router 拉取线路列表。

Gateway 启动后立即在后台按线路验证 Quote，每 4 分钟刷新一次。请求复用同一线路的 5 分钟缓存。首次请求若遇到正在进行的验证，会等待该次验证。刷新失败会移除该线路的旧缓存，下次请求重新验证。验证失败不会放宽信任策略。

仅使用本地线路预热时，至少一条线路预热成功后 `/readyz` 才报告就绪。混合部署时保留原有链上 Broker 的就绪条件。两组预热独立调度，链上预热跳过本地配置的线路地址。

## 验证和计费

Gateway 按线路隔离 Quote 缓存。首次获取和刷新时，Gateway 先验证 DCAP、撤销信息、MRTD、RTMR1、RTMR2 和启动清单哈希，再用 Quote 的 `report_data` 中的签名地址核对 `ZG-Quote-Signature`，确认响应绑定能力后才缓存密钥。签名地址与加密公钥来自同一份 Quote。已发出的请求沿用发送时的签名地址。

同步和流式请求在密封字段 `_teetls_route.vendor` 中携带 Gateway 选定的公开厂商身份。Router 可以改写模型别名。Shell 在转发前按别名解析实际厂商并核对密封身份，缺少密封策略返回 400，身份不符返回 403。相同公开身份下的渠道和模型不由此字段区分。普通链上 Broker 不携带该策略。启用线路前应配套升级 Gateway 和 Shell，旧版本与新版本混用会拒绝密封请求。

同步和流式调用中，Gateway 将密封请求经 Router 转发，直接向已配置的 Shell 请求 `GET /v1/signature/{key}`。每次对照请求与响应的密文摘要验证主签名，并验证绑定相同摘要、厂商及叶证书指纹的路由签名。

当前 Shell 禁止异步任务，不发布异步图片能力。以下是保留的协议逻辑，仅在将来重新开放后适用。异步图片生成要求预览返回 `tee_async_images=true`。Gateway 将本次选择的厂商和允许的指纹放进密封字段 `_teetls_route`，Shell 解密后移除该字段，在转发前检查厂商，在生成结果封装前检查 Egress 证据。轮询沿用协议 §7.5 的无状态解密，校验请求绑定、任务 ID、完成状态和图片数。Gateway 不会在轮询时再次取回双签名。用户侧的完整任务 ID 包含解密凭据，不要记录或公开。

证书指纹标识 TLS 对端。单次调用与该对端的关联依赖受信任的 Shell 和 Egress 实现。Dev CVM 手动启动容器时，启动清单不能证明后加的二进制版本。正式环境应核准包含实际工作负载的部署及其度量。

Router 在 Gateway 取回响应证明之前已记录上游消耗。预览中的能力标记和账单中的 `trust_mode=verified` 均不能替代逐请求验签结论。返回证明错误时，普通请求失败，流式可能已经交付部分内容。流式调用方需要处理错误事件并确认成功结束，不能只看 HTTP 状态。
