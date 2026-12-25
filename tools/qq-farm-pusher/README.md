# QQ 经典农场 · Windows 免配置一键取码助手 (`qq-farm-pusher`)

纯 Go 标准库零依赖实现的本机抓码助手，用来替代 ProxyPin / Charles 等需要手动配域名白名单与脚本的抓包工具。

## 核心安全特性
- **纯本机运行，绝不走服务端 MITM**：每台电脑首次运行时在本机 `%LOCALAPPDATA%\QQFarmPusher` 随机生成独立 RSA-2048 根证书（仅装当前用户根证书库，无需管理员权限）。
- **MITM 白名单严格锁死 `gate-obt.nqf.qq.com`**：其余所有 HTTPS 网站与应用全部原样 TCP 透传，不做任何解密。
- **强制阻断原 WS 请求**：截获 `/prod/ws` 中的 `code` 与 `ver` 后立即返回 `403 Forbidden` 并关闭连接，防止官方客户端抢先消费一次性 `code`。
- **退出必还原系统代理**：启动前备份原始 Windows 注册表代理设置（含断电备份恢复），登录成功、按 `Ctrl+C` 或点击右上角 `X` 关闭窗口均立即自动还原并刷新 WinINet。

## 编译方式

```bash
cd tools/qq-farm-pusher
go test -v ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o qq-farm-pusher.exe .
```

将编译好的 `qq-farm-pusher.exe` 放置到服务端数据目录 `<FARM_DATA_DIR>/helper/qq-farm-pusher.exe`（或设置环境变量 `WIN_HELPER_EXE_PATH`），即可自动开启服务端的 `/api/farm/capture-script/win-guide` 与 `/api/farm/capture-script/win-bundle` 动态打包下载接口。

## 常用命令行参数
- `--token <agy_...>`：指定或更新专属推码口令
- `--server <https://...>`：指定服务端公网地址
- `--reset`：清除本机已保存的口令
- `--restore-proxy`：从备份文件手动恢复 Windows 系统代理
- `--uninstall-ca`：从当前用户根证书库卸载本机根证书
