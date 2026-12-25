# Gateway 与 TeeTLS 线路

## 启用条件

Router 的 server 和 worker 对同一条 Supply Line 都要设置 `tee_enabled: true`。地址由线路名生成，前缀为 `0x00000001`。合成地址用于路由，不参与 TeeTLS 的链上审批。TeeTLS 无需在 InferenceServing 中注册。

Gateway 在 Router 模式下启用 `ZG_GATEWAY_TEETLS=true`，默认关闭。需要开启 Quote 验证、响应验签和 `ZG_GATEWAY_PROVIDER_ENFORCE`，满足该开关现有的链上验证、预热、运行版本及注册表要求。Gateway 不再读取 TeeTLS 线路 JSON。Shell 的模型映射、价格和上游配置仍由 TeeTLS 部署管理。

## 发现与验证

1. Gateway 启动时通过 Router 的公开接口 `GET /v1/providers` 获取 TeeTLS 合成地址和 Endpoint。同一地址下可密封的模型必须提供一致的 Endpoint。Router 标为 `standard` 且服务类型明确不支持密封的记录（如语音合成、图片编辑）不参与比较。若线路只有这类记录，Gateway 仍将其列入明文屏蔽名单。仅接受 Phala 的 `https://<40位小写十六进制应用ID>-<端口>.dstack-<区域>.phala.network` 源地址。直连时检查目标 IP，禁止内网访问、环境代理和 HTTP 重定向。
2. 启动预热、定期刷新和更换地址时，Gateway 校验 DCAP Quote、RTMR3 事件日志中的应用 ID、启动清单摘要、Quote 响应签名及响应绑定能力。加密公钥与 Signer 来自同一份 Quote。
3. Gateway 要求 PC Trust 的全局 `PROVIDER_OS_IMAGE` 和空作用域的 `PROVIDER_TEETLS_COMPOSE`（Kind 4） 均生效，同时沿用现有运行版本检查。前者的摘要为依次拼接 MRTD、RTMR1、RTMR2 原始字节后的 SHA-256，后者为 app-compose SHA-256。使用热缓存密钥时也检查审批结果，撤销按注册表缓存刷新和故障宽限机制生效。
4. 实际推理仍通过带用户鉴权的 `POST /v1/routing/preview` 选择线路地址和非空厂商标识。Preview 可以省略 Endpoint。若它与目录不一致，Gateway 尝试刷新公开目录，仍不一致时排除该候选。只有公开目录能提供访问地址。Gateway 在密封字段 `_teetls_route.vendor` 中绑定所选厂商。Shell 在转发前核对实际厂商，不符时返回 403。同一公开厂商下的不同渠道和模型不由该字段区分。
5. 响应结束后，Gateway 直接访问本次验证过的 Endpoint 的 `GET /v1/signature/{ZG-Res-Key}`，无需令牌。主签名绑定请求和响应密文。路由签名绑定 `requestHash:responseHash:centralized:vendor`，两份签名必须来自同一受验证的 Signer。上游证书由 CVM 内的 Egress 校验，Gateway 不再独立核对叶证书指纹。

需要密封时请使用 `X-0G-Encrypted-Transit: required`。当前线路仅接入同步业务和流式输出。实际模型和接口以 Router 预览为准。异步任务不参与选择。验签前上游可能已计费，流式调用可能已交付部分内容，调用方必须检查最终完成状态。

## 缓存与切换

启用预热后，Gateway 默认每 4 分钟重新读取公开目录并刷新 Quote，不发送用户凭证或路由请求头。Quote 缓存有效期为 5 分钟。目录中首次出现的地址会建立独立的验证缓存，消失的地址不再用于新请求。目录接口暂时不可用时，最多沿用上次成功读取后 10 分钟内的目录，仍须通过正常的 Quote 和链上审批检查。目录仍可见但没有已批准热 Quote 的线路会进入 Gateway 发给 Router 的明文屏蔽列表。该列表按地址生效，无法约束绕过 Gateway 的流量，也无法辨别 Router 在同一地址背后临时切换的实例。

同一份 Compose 可以在多条线路复用审批，各实例仍须单独验证 Quote。普通 Provider 的 Kind 2 审批不能替代 Kind 4。Kind 4 只批准转发程序，不能证明外部厂商运行在 TEE 中。按 PC Trust 的审批要求，正式批准前还需落实 Egress 链上域名白名单校验。

开启 TeeTLS 后，Gateway 的 `/readyz` 要求链上 Provider 和 TeeTLS 各至少有一个通过预热。两类预热分别检查时效，任何一类尚未完成、已过期或可用数量为零，都会返回 503 并标明失败来源。关闭 TeeTLS 时沿用原有链上预热判断。`/healthz` 和推理请求的处理逻辑不变。

切换前先批准新版 Compose 并保留旧审批。变更 Router 的 Endpoint 后，新请求使用新实例的独立缓存。已发请求仍向原实例查询签名，需等旧实例排空再下线。如果 Router 在预览和实际转发之间改投另一实例，密钥可能不匹配。多条 TeeTLS 线路并存时，切流前还需确认目标实例已完成验证。
