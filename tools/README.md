# Sysinternals 工具放置處

本工具**不會自動下載**任何檔案。若要啟用 Autoruns / Sigcheck 交叉驗證，請自行從 Microsoft 官方網站下載，解壓縮後將下列檔案放在此資料夾：

| 檔案 | 官方來源 |
|---|---|
| `autorunsc64.exe` | https://learn.microsoft.com/sysinternals/downloads/autoruns |
| `sigcheck64.exe` | https://learn.microsoft.com/sysinternals/downloads/sigcheck |

執行前本工具會驗證檔案具有 **Microsoft Corporation** 的有效 Authenticode 簽章，否則不會使用。

## EULA

Sysinternals 工具第一次執行需要接受 EULA，接受時會寫入：

```
HKCU\Software\Sysinternals\AutoRuns\EulaAccepted = 1
HKCU\Software\Sysinternals\SigCheck\EulaAccepted = 1
```

這是本工具唯一可能的登錄寫入，因此預設**不會**接受。若您同意，請加上 `-AcceptSysinternalsEula`：

```powershell
.\Invoke-InfostealerForensics.ps1 -AcceptSysinternalsEula
```

## Sysmon

本工具只查詢 Sysmon 是否已安裝並讀取其事件，**不會安裝、啟動或修改 Sysmon**。
