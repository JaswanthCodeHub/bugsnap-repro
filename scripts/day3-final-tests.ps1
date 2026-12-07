
$ErrorActionPreference = "Stop"

Set-Location E:\Projects\bugsnap-repro

Add-Type -AssemblyName System.Net.Http

$baseUrl = "http://127.0.0.1:4000"
$workspaceId = "cmwojeblm0000n0eckkp168gg"
$ownerUserId = "cmwoj657m0000mgecrbbb1vp5"

$client = [System.Net.Http.HttpClient]::new()
$results = @()

function Test-HttpStatus {
    param(
        [string]$Label,
        [string]$Method,
        [string]$Uri,
        [hashtable]$Headers,
        [string]$JsonBody,
        [int]$Expected
    )

    $request = $null
    $response = $null

    try {
        $request = [System.Net.Http.HttpRequestMessage]::new(
            [System.Net.Http.HttpMethod]::new($Method),
            [Uri]$Uri
        )

        if ($Headers) {
            foreach ($key in $Headers.Keys) {
                [void]$request.Headers.TryAddWithoutValidation(
                    $key,
                    [string]$Headers[$key]
                )
            }
        }

        if ($PSBoundParameters.ContainsKey("JsonBody")) {
            $request.Content = [System.Net.Http.StringContent]::new(
                $JsonBody,
                [System.Text.Encoding]::UTF8,
                "application/json"
            )
        }

        $response = $client.SendAsync(
            $request
        ).GetAwaiter().GetResult()

        $actual = [int]$response.StatusCode

        if ($actual -eq $Expected) {
            Write-Host "$Label : PASSED (HTTP $actual)" -ForegroundColor Green
            return $true
        }

        Write-Host "$Label : FAILED (Expected $Expected, got $actual)" -ForegroundColor Red
        return $false
    }
    catch {
        Write-Host "$Label : TEST ERROR" -ForegroundColor Red
        Write-Host $_.Exception.Message
        return $false
    }
    finally {
        if ($response) { $response.Dispose() }
        if ($request) { $request.Dispose() }
    }
}

try {
    # LOGIN THREE USERS
    $users = @(
        @{ email = "day3.auth@bugsnap.local"; password = "BugSnap-Dev-2026!" },
        @{ email = "day3.admin@bugsnap.local"; password = "BugSnap-Admin-2026!" },
        @{ email = "day3.member@bugsnap.local"; password = "BugSnap-Member-2026!" }
    )

    $logins = @()

    foreach ($user in $users) {
        $body = $user | ConvertTo-Json -Compress

        $login = Invoke-RestMethod `
            -Method POST `
            -Uri "$baseUrl/auth/login" `
            -ContentType "application/json" `
            -Body $body

        if (-not $login.accessToken) {
            throw "Login did not return a JWT"
        }

        $logins += $login
    }

    $ownerHeaders = @{
        Authorization = "Bearer $($logins[0].accessToken)"
    }

    $memberHeaders = @{
        Authorization = "Bearer $($logins[2].accessToken)"
    }

    Write-Host "ALL THREE USERS LOGGED IN" -ForegroundColor Green

    # TEST 1: INVALID JWT
    $results += Test-HttpStatus `
        -Label "Invalid JWT rejection" `
        -Method GET `
        -Uri "$baseUrl/auth/me" `
        -Headers @{ Authorization = "Bearer invalid.jwt.token" } `
        -Expected 401

    # CREATE EXPIRED JWT USING POWERSHELL
    $secretLine = Get-Content ".env" |
        Where-Object { $_ -match '^JWT_SECRET=' } |
        Select-Object -First 1

    if (-not $secretLine) {
        throw "JWT_SECRET not found in root .env"
    }

    $secret = $secretLine.Substring("JWT_SECRET=".Length)

    function ConvertTo-Base64Url {
        param([byte[]]$Bytes)

        $value = [Convert]::ToBase64String($Bytes)
        $value = $value.TrimEnd([char[]]@('='))
        $value = $value.Replace('+', '-').Replace('/', '_')

        return $value
    }

    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

    $headerJson = '{"alg":"HS256","typ":"JWT"}'

    $payloadJson = [ordered]@{
        sub = $ownerUserId
        iat = [long]($now - 120)
        exp = [long]($now - 60)
    } | ConvertTo-Json -Compress

    $headerSegment = ConvertTo-Base64Url (
        [Text.Encoding]::UTF8.GetBytes($headerJson)
    )

    $payloadSegment = ConvertTo-Base64Url (
        [Text.Encoding]::UTF8.GetBytes($payloadJson)
    )

    $unsignedToken = "$headerSegment.$payloadSegment"

    $hmac = [System.Security.Cryptography.HMACSHA256]::new(
        [Text.Encoding]::UTF8.GetBytes($secret)
    )

    try {
        $signatureBytes = $hmac.ComputeHash(
            [Text.Encoding]::UTF8.GetBytes($unsignedToken)
        )
    }
    finally {
        $hmac.Dispose()
    }

    $signature = ConvertTo-Base64Url $signatureBytes
    $expiredToken = "$unsignedToken.$signature"

    # TEST 2: EXPIRED JWT
    $results += Test-HttpStatus `
        -Label "Expired JWT rejection" `
        -Method GET `
        -Uri "$baseUrl/auth/me" `
        -Headers @{ Authorization = "Bearer $expiredToken" } `
        -Expected 401

    # TEST 3: CROSS-WORKSPACE ACCESS
    $privateBody = @{
        name = "Private Security Test Workspace"
        slug = "private-test-" + (Get-Date -Format "yyyyMMddHHmmssfff")
    } | ConvertTo-Json -Compress

    $privateWorkspace = Invoke-RestMethod `
        -Method POST `
        -Uri "$baseUrl/workspaces" `
        -Headers $memberHeaders `
        -ContentType "application/json" `
        -Body $privateBody

    $privateWorkspaceId = $privateWorkspace.workspace.id

    $results += Test-HttpStatus `
        -Label "Cross-workspace access rejection" `
        -Method GET `
        -Uri "$baseUrl/workspaces/$privateWorkspaceId/members" `
        -Headers $ownerHeaders `
        -Expected 403

    # TEST 4: OWNER ROLE PROTECTION
    $roleBody = @{
        role = "MEMBER"
    } | ConvertTo-Json -Compress

    $results += Test-HttpStatus `
        -Label "OWNER role protection" `
        -Method PATCH `
        -Uri "$baseUrl/workspaces/$workspaceId/members/$ownerUserId/role" `
        -Headers $ownerHeaders `
        -JsonBody $roleBody `
        -Expected 403

    # SUMMARY
    $passed = @($results | Where-Object { $_ -eq $true }).Count
    $failed = @($results | Where-Object { $_ -eq $false }).Count

    Write-Host "`n==================================" -ForegroundColor Cyan
    Write-Host "DAY 3 SECURITY TEST REPORT" -ForegroundColor Cyan
    Write-Host "==================================" -ForegroundColor Cyan

    Write-Host "Passed: $passed / 4" -ForegroundColor Green
    Write-Host "Failed: $failed / 4"

    if ($failed -eq 0) {
        Write-Host "ALL FOUR SECURITY TESTS PASSED!" -ForegroundColor Green
    }
    else {
        Write-Host "SOME TESTS NEED FIXING." -ForegroundColor Red
    }
}
finally {
    $client.Dispose()
}
