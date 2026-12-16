param(
    [string[]]$APIs
)

function Get-ApiHash {
    param([string[]]$InputList)

    if ($null -eq $InputList -or $InputList.Count -eq 0) {
        $InputList = @("NtOpenProcess", "NtOpenThread", "NtQuerySystemInformation")
    }

    # 2^32 es el limite de un DWORD
    $limit = [bigint]4294967296 

    foreach ($api in $InputList) {
        [bigint]$hash = 0x35
        [bigint]$magic = 0xab10f29f

        foreach ($char in $api.ToCharArray()) {
            [bigint]$c = [int]$char
            $hash = (($hash * $magic) + $c) % $limit
        }

        $hashHex = "0x$(([Int64]$hash).ToString('x8'))"
        Write-Host "$api`t $hashHex"
    }
}

Get-ApiHash -InputList $APIs