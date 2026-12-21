# 三端接入与验收

只在已授权的隔离测试设备、测试环境和调试构建上使用。以下以电脑 `192.168.1.20:8080`、手机 `192.168.1.53` 为例。先从 [README](README.md) 的 `init` 生成实际配置，别用示例地址连真实服务。

## 共同准备

1. 手机和电脑接同一可信局域网，确认无客户端隔离、防火墙允许测试设备访问该端口。手机端填电脑 IPv4，**不是** `127.0.0.1`，也不是联调后端 IP。客户端到电脑使用 HTTP 代理，HTTPS 通过 CONNECT 建立。
2. 运行 `.venv/bin/appcap ca`，安全传输输出中的 `mitmproxy-ca-cert.pem` 或 `.cer` 公钥证书，核对 SHA-256。不要复制同目录其他文件、安装未知证书或把 CA 打入发布包。若换 `--state`，证书与数据库也随之更换。
3. 只在调试包内，对列出的授权域名使用该代理。若 `profile.app_tag` 为 `search-debug`，同时添加 `X-Appcap-App: search-debug`。这只是用于区分同域请求的调试标识，非授权凭据。AppCap 不会自动识别包名，也不会帮手机改网络设置。
4. 若只能用 Wi-Fi 手动代理，未授权范围的其他连接将被拒绝，可能导致系统提示无网络。优先使用独享测试机和应用级代理，确认 App 不会因此切回移动数据。不要把日常设备设为全局代理。

## Android

调试包可在专用 OkHttpClient 等客户端显式配置 HTTP 代理，仅给测试域名使用，或在当前 Wi-Fi 网络详情的高级设置中设「代理 → 手动」。Android 7+ 的现代目标 SDK 应用一般不会默认信任用户 CA；建议只给自有 Debug 构建增加专用信任锚。

将公钥 PEM 放入 `app/src/debug/res/raw/appcap_ca.pem`，在 `app/src/debug/res/xml/appcap_network_security.xml` 合并如下配置：

```xml
<network-security-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="@raw/appcap_ca" />
    </trust-anchors>
  </debug-overrides>
</network-security-config>
```

在 Debug 清单的 `<application>` 里引用 `android:networkSecurityConfig="@xml/appcap_network_security"`。已有安全配置时，合并到现有 Debug 配置，保持 Release 配置不变。自建 TLS 栈、原生 SDK 和 WebView 可能采用不同代理或信任策略，要分别在测试构建中确认。参考 [Android Network Security Configuration](https://developer.android.com/privacy-and-security/security-config)。

## iOS

自有调试包可用独立的 `URLSessionConfiguration` 为测试请求配置代理。若用 Wi-Fi 代理，进入「设置 → 无线局域网 → 当前网络 ⓘ → 配置代理 → 手动」，填写电脑地址和端口。仅在专用测试机上通过受信渠道安装 `.cer` 描述文件，按系统提示完成「已下载描述文件」安装。

手动安装后还需要在「设置 → 通用 → 关于本机 → 证书信任设置」中，对核对过指纹的 `AppCap Debug CA` 开启完全信任。由组织管理的设备按管理员流程办理。先用 HTTPS Mock 检查信任，避免把 ATS 的明文限制误判为代理故障。参考 [Apple 证书信任说明](https://support.apple.com/zh-cn/102390)。

## HarmonyOS / HarmonyOS NEXT

优先在调试包的 Network Kit 客户端按请求指定代理。以支持 `usingProxy` 与 `caPath` 的 ArkTS 动态 API 为例（API 10 起，实际以项目 SDK 类型为准）：

```ts
import { http } from '@kit.NetworkKit';

async function checkAppCap(filesDir: string): Promise<number> {
  const req = http.createHttp();
  try {
    const result = await req.request(
      'https://search.demo.test/api/catalog?channel=demo',
      {
        method: http.RequestMethod.POST,
        usingProxy: { host: '192.168.1.20', port: 8080, exclusionList: [] },
        caPath: `${filesDir}/appcap-ca.pem`,
        usingCache: false,
        header: { 'X-Appcap-App': 'search-debug', 'Content-Type': 'application/json' },
        extraData: JSON.stringify({ q: '海边', page: 1 })
      }
    );
    return result.responseCode;
  } finally {
    req.destroy();
  }
}
```

这段请求用于下文的样例 Mock。`filesDir` 传 `UIAbilityContext.filesDir`，需预先通过调试构建把**公钥 PEM** 放到对应沙盒路径，不能用电脑路径、`rawfile` 名称或 `.p12` 代替；另需声明 `ohos.permission.INTERNET`。使用系统 WLAN 手动代理时，支持该设置的客户端可用 `usingProxy: true`；自定义网络栈、ArkWeb 与其他 SDK 需各自核对。不要关闭 TLS 校验。参考 [OpenHarmony HTTP 接口定义](https://github.com/openharmony/interface_sdk-js/blob/master/api/%40ohos.net.http.d.ts)。

## 不连任何真实后端的验收

在项目目录启动**样例**（换成实际 IP；测试其他平台可把 `harmony` 标签换为 `ios` 或 `android`）：

```sh
.venv/bin/appcap start --authorized --listen 192.168.1.20 --port 8080 --device 192.168.1.53=harmony
```

从已配代理、CA 和标记头的测试包发 `POST https://search.demo.test/api/catalog?channel=demo`，正文 `{"q":"海边"}`。这个保留域名不依赖公网 DNS，测试包必须通过显式代理发送。期望 200、`errno=0`、两条搜索结果；另一个终端核对：

```sh
.venv/bin/appcap list --device harmony --rule search-mock --limit 1
.venv/bin/appcap show --device harmony --rule search-mock --pointer /request/query
.venv/bin/appcap html --device harmony --rule search-mock
```

看见 `version=1.2.0` 与 HTML 里的两条结果后，停止样例，改用 README 的 `--profile local.profile.json --rules local.rules.json` 启动，测试包也改回测试环境地址。

## 常见结果

| 现象 | 先看这里 |
| --- | --- |
| 没有任何记录 | 是否已出现 `ready`，手机 IP 是否变化，是否有 `device_denied`；检查电脑地址、防火墙、Wi-Fi 隔离、缓存、直连和 QUIC。 |
| `client_tls_failed` | 确认项目 CA 指纹和调试构建信任配置。证书固定或双向 TLS 需应用团队提供正式支持的测试配置。 |
| 开启 Wi-Fi 代理后登录页空白、静态资源失败 | 检查是否拦截了其他域名。按 README 第 2 节用 `--only-path` 仅抓指定接口，或在调试包内只给目标请求设置代理。 |
| `upstream_tls_failed` | 核对联调机器端口、证书对原域名是否有效，检查 `--upstream-ca`。 |
| 403 且没有记录 | `origin_denied` 或 `app_marker_required`，检查授权源的协议/端口、Host、标记头；不在范围内的请求不入库。 |
| 403 且有记录 | `no_rule` 表示使用了 `block` 模式，检查方法、路径、设备标签和 Query，或切换为已授权的直通配置。 |
| 422 / 502 / 503 | 依次检查正文类型和路由限制、后端连接或响应格式、规则文件校验。用 `appcap validate` 时传与 `start` 相同的配置路径。 |

结束时先撤销应用内或 Wi-Fi 代理，关闭证书信任并移除调试证书 / 描述文件和沙盒公钥，恢复原网络设置，Ctrl+C 关闭电脑代理。最后按团队要求处理本地测试数据和导出的 HTML。
