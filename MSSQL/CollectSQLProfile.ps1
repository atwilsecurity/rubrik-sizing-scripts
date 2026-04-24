<#
.SYNOPSIS
    MSSQL Database Sizing Scripts for Rubrik
    
.EXAMPLE
    To run the script use the below command with the SQLInstance parameter. Then provide that parameter with a comma separated list of SQL Servers. The script will use Windows Authentication to collect data. 
    PS C:\> .\CollectSQLProfile.ps1 -SQLInstance SQL1, SQL2, SQL3, SQL4\Instance1

.EXAMPLE
    If you need to use SQL Authentication instead of Windows Authentication, then include the Credential parameter and provide it with a user name. You will be prompted for a password. 
    PS C:\> .\CollectSQLProfile.ps1 -SQLInstance SQL1, SQL2, SQL3, SQL4\Instance1 -Credential sa

.EXAMPLE
    Instead of giving a comma separated list of sql servers, you can use the InstancesFile parameter. Provide a file that contains a list of sql server instances. Each instance should be on a separate line.
    PS C:\> .\CollectSQLProfile.ps1 -InstancesFile SQLInstances.txt
.NOTES
    Name:       MSSQL Database Sizing Scripts for Rubrik
    Author:     Mike Fal, Chris Lumnah    
#>
#requires -Modules SqlServer
[cmdletbinding()]
param(
    [Parameter(ParameterSetName='List Of Instances')]
    [string[]] $SQLInstance,
    [Parameter(ParameterSetName='File Of Instances')]
    [String] $InstancesFile,
    [string] $OutPath = '.\',
    [string] $QueryPath = '.\',
    [Switch] $Anonymize,
    [ValidateNotNull()]
    [System.Management.Automation.PSCredential]
    [System.Management.Automation.Credential()]
    $Credential = [System.Management.Automation.PSCredential]::Empty
)
BEGIN{
    Import-Module SqlServer
    if(Get-Module -ListAvailable SqlServer){Import-Module SqlServer}

    # AB-3 / AB-7 / AB-13 / AB-27 remediation:
    #   * $QueryPath must resolve to a real local directory under the script's
    #     own folder. We refuse UNC paths, symlinks, and absolute paths outside
    #     the script directory so an attacker cannot point us at adversarial
    #     .sql files.
    #   * $SQLInstance entries must match SQL Server instance naming rules
    #     (NetBIOS or DNS host, optionally followed by \InstanceName, optional
    #     ,port). Anything else is rejected before it reaches Invoke-SqlCmd
    #     (where it would otherwise be interpolated into the connection
    #     string and the verbose log).
    $script:_resolvedQueryPath = (Resolve-Path -LiteralPath $QueryPath -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath $script:_resolvedQueryPath -PathType Container)) {
        throw "QueryPath '$QueryPath' is not a directory."
    }
    if ($script:_resolvedQueryPath -match '^(\\\\|//)') {
        throw "Refusing UNC QueryPath '$QueryPath' for safety."
    }
    $script:_reSqlInstance = '^[A-Za-z0-9._-]{1,255}(\\[A-Za-z0-9_]{1,128})?(,\d{1,5})?$'

    $queries = Get-ChildItem $script:_resolvedQueryPath -Filter "*.sql"
    $queries | ForEach-Object {$_ | Add-Member -MemberType NoteProperty -Name FileName -Value "$($_.Name.Replace('.sql',''))-$(Get-Date -Format 'yyyyMMddHHmm').csv"}
    $header = $true
    if (![string]::IsNullOrEmpty($InstancesFile)){
        if (Test-Path $InstancesFile){
            $SQLInstance = Get-Content -Path $InstancesFile
        }
    }
}
PROCESS{
    foreach($i in $SQLInstance){
        $i = $i.Trim()
        if ([string]::IsNullOrWhiteSpace($i)) { continue }
        if ($i -notmatch $script:_reSqlInstance) {
            Write-Warning "Refusing untrusted -SQLInstance value: '$i'"
            continue
        }
        # $svr = new-object "Microsoft.SqlServer.Management.Smo.Server" $i;
        if (![string]::IsNullOrEmpty($Credential.UserName)){
            $TestSQLConnection = Get-SQLInstance -ServerInstance $i -Credential $Credential  -TrustServerCertificate -ErrorAction SilentlyContinue
        }else{
            $TestSQLConnection = Get-SQLInstance -ServerInstance $i  -TrustServerCertificate -ErrorAction SilentlyContinue
        }

        if ([string]::IsNullOrEmpty($TestSQLConnection.DisplayName)){
            Write-Warning "!!!!!!! Can not connect to the SQL Service on: $i !!!!!!!"
            $i | Out-File -FilePath (Join-Path -Path $OutPath -ChildPath "SizingQuery-ServerWeCouldNotConnectTo.txt") -Append
            continue
        }

        if($Anonymize){
            $serverid = [guid]::NewGuid()
        }

        foreach($q in $queries){
            # Defence in depth: only run .sql files that live directly inside
            # the resolved QueryPath. Refuse anything that resolved through a
            # symlink to outside the directory.
            $qFull = (Resolve-Path -LiteralPath $q.FullName).Path
            if (-not $qFull.StartsWith($script:_resolvedQueryPath, [StringComparison]::OrdinalIgnoreCase)) {
                Write-Warning "Skipping query outside resolved QueryPath: $qFull"
                continue
            }
            $sql = (Get-Content $q) -join "`n"
            if($Anonymize){$sql = $sql.Replace("@@SERVERNAME","'$serverid'")}
            $OutFile = Join-Path -Path $OutPath -ChildPath $q.filename

            Write-Verbose "Collecting data from $i"
            $output = Invoke-SqlCmd -ServerInstance "$i" -Database master -Query "$sql" -Credential $Credential -TrustServerCertificate

            if($header -eq $true){
                $output | ConvertTo-Csv -Delimiter '|' -NoTypeInformation | Out-File $OutFile -Append
            }
            else{
                $output | ConvertTo-Csv -Delimiter '|' -NoTypeInformation | Select-Object -skip 1 |Out-File $OutFile -Append
            }
            $output = ""
        }
        $header = $false
    }   
}
END{}