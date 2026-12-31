package agent

// SampleConfig returns a ready-to-edit agent.yaml example covering every
// supported option of Config. It is printed by `tunnel-agent sample-config`.
func SampleConfig() string {
	return sampleConfigYAML
}

const sampleConfigYAML = `# TunnelFly 被控端 Agent 配置样例（由 ` + "`tunnel-agent sample-config`" + ` 输出）
# 必填：server.address 与 client.token；其余均可留空使用默认值。
# 主机ID（host_id）由 Agent 首次启动时自动生成并持久化到 state_file，启动时打印到日志，
# 并上报服务端登记；管理端「客户端」页可查看主机ID与配对 token。
server:
  # 服务端 WSS 地址（例如 wss://tunnel.example.com:443）
  address: "wss://tunnel.example.com:443"
  # 以下两项通常留空：客户端已内嵌与服务端匹配的 CA 证书，无需 ca_file。
  # ca_file: "/etc/tunnel-fly/ca.crt"
  # insecure_skip_verify: false

client:
  # 客户端显示名称，留空则默认使用主机名
  name: "kylin-workstation-01"
  # 必填：配对 token（未配置或格式非法时启动报错），建议使用高熵随机串
  token: "tkn_replace_with_a_random_secret"
  # 以下两项通常留空：显式填写 host_id 时以配置为准（不读写状态文件）
  # host_id: "HOST-1A2B-3C4D-5E6F-7A8B"
  # state_file: "/var/lib/tunnel-fly/agent-state.json"
  heartbeat_interval: 15s
  reconnect_min: 1s
  reconnect_max: 30s

# 可访问网段：上报服务端后下发给持有同一主机ID + 配对 token 的访问端
routes:
  - name: "office-lan"
    cidr: "192.168.1.0/24"
    port_policy: allow          # all | allow | deny
    ports: "22,80,443,8080,3389" # port_policy 为 allow/deny 时生效
    enabled: true

# 可选：单服务端口映射（非必需）
# services:
#   - name: "web"
#     protocol: "raw_tcp"       # 默认 raw_tcp
#     local_ip: "127.0.0.1"
#     local_port: 8080
#     desired_public_port: 10080
#     allowed_cidrs: ["203.0.113.0/24"]
#     enabled: true

# 访问端向本机推送文件时的接收配置
file_transfer:
  enabled: true
  # 接收目录，留空时：Windows 为 %USERPROFILE%\Downloads\TunnelFly，其余平台为 ./received
  receive_dir: "/var/lib/tunnel-fly/received"
  max_file_size: 4294967296    # 单文件上限（字节），默认 4 GiB

# P2P 直连文件传输（第一优先级；失败时自动降级为服务端中转）
p2p:
  enabled: true                # false 时不监听、不上报，全部走服务端中转
  listen_addr: "0.0.0.0:0"     # P2P 监听地址；0 为随机高端口，需要手工端口映射时固定端口
  public_endpoints: []         # 手工端口映射的公网入口，如 ["203.0.113.10:40000"]
  auto_nat_mapping: false      # true 时尝试通过 UPnP IGD 自动映射监听端口到路由器公网端口

logging:
  level: info                  # debug | info | warn | error
  file: "/var/log/tunnel-fly/agent.log"
`
