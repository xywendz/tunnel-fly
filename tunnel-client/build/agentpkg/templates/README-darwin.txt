TunnelFly 被控端 Agent（macOS 命令行版）
========================================

本目录包含：

  tunnel-agent          被控端 Agent 二进制（纯 Go 静态编译，零特权）
  agent.yaml.example    配置样例
  README.txt            本说明

使用步骤
--------

1. 复制配置样例并填写服务端地址与配对 Token：

     cp agent.yaml.example agent.yaml
     vi agent.yaml

   必填项：server.address（wss://主机:端口）、client.token（与管理端「客户端」页查看的 Token 一致）。
   host_id 首次启动时自动生成并保存，启动日志会打印 host_id=...。

2. 前台运行：

     ./tunnel-agent -config agent.yaml

3. 如需常驻运行，可使用 launchd 或 supervisor 托管上述命令。
