# Synthetic loopback fixture only. Compatible with PowerShell 5.1 and 7.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
$inputJson = [Console]::In.ReadToEnd()
if ([Text.Encoding]::UTF8.GetByteCount($inputJson) -gt 4096) { throw 'fixture limit' }
$handler = New-Object System.Net.Http.HttpClientHandler
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = New-Object System.Net.Http.HttpClient -ArgumentList $handler
$client.Timeout = [TimeSpan]::FromSeconds(10)
$content = New-Object System.Net.Http.StringContent -ArgumentList @($inputJson,[Text.Encoding]::UTF8,'application/json')
try {
    $response = $client.PostAsync('http://127.0.0.1:8765/apply',$content).GetAwaiter().GetResult()
    try {
        [Console]::WriteLine([int]$response.StatusCode)
        [Console]::Write($response.Content.ReadAsStringAsync().GetAwaiter().GetResult())
    } finally { $response.Dispose() }
} finally { $content.Dispose(); $client.Dispose(); $handler.Dispose() }
