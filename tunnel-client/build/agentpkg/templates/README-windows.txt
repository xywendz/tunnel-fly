TunnelFly 被控端 Agent（Windows 命令行版）
=========================================

本目录包含：

  tunnel-agent.exe      被控端 Agent 二进制（纯 Go 静态编译，零特权）
  agent.yaml.example    配置样例
  README.txt            本说明

使用步骤
--------

1. 复制配置样例并填写服务端地址与配对 Token：

     copy agent.yaml.example agent.yaml
     notepad agent.yaml

   必填项：server.address（wss://主机:端口）、client.token（与管理端「客户端」页查看的 Token 一致）。
   host_id 首次启动时自动生成并保存，启动日志会打印 host_id=...。

2. 前台运行：

     tunnel-agent.exe -config agent.yaml

3. 如需开机后台运行，可使用「任务计划程序」或第三方服务包装工具把上面的命令注册为系统服务
   （Windows 图形化客户端请使用 TunnelFly-setup-windows-amd64.exe 安装包）。
