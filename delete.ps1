#####################################################
# HelloID-Conn-Prov-Target-Blocklist-SQL-Delete
# Use data from dependent system
#####################################################

$table = $actionContext.configuration.table

$attributeNames = $($actionContext.Data | Select-Object * -ExcludeProperty employeeId, whenDeleted, whenCreated, whenUpdated).PSObject.Properties.Name

#region functions
function Get-MSEntraCertificate {
    [CmdletBinding()]
    param(
        [parameter(Mandatory)]
        [string]
        $CertificateBase64String,

        [parameter(Mandatory)]
        [string]
        $CertificatePassword
    )
    try {        
        $rawCertificate = [system.convert]::FromBase64String($CertificateBase64String)
        $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($rawCertificate, $CertificatePassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
        Write-Output $certificate
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Get-MSEntraAccessToken {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[[String], [String]]])]
    param(
        [Parameter(Mandatory)]
        $Certificate,

        [parameter(Mandatory)]
        [string]
        $TenantID,

        [parameter(Mandatory)]
        [string]
        $AppId
    )
    try {
        # Get the DER encoded bytes of the certificate
        $derBytes = $Certificate.RawData

        # Compute the SHA-256 hash of the DER encoded bytes
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha256.ComputeHash($derBytes)
        $base64Thumbprint = [System.Convert]::ToBase64String($hashBytes).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # Create a JWT (JSON Web Token) header
        $header = @{
            'alg'      = 'RS256'
            'typ'      = 'JWT'
            'x5t#S256' = $base64Thumbprint
        } | ConvertTo-Json
        $base64Header = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($header))

        # Calculate the Unix timestamp (seconds since 1970-01-01T00:00:00Z) for 'exp', 'nbf' and 'iat'
        $currentUnixTimestamp = [math]::Round(((Get-Date).ToUniversalTime() - ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime()).TotalSeconds)

        # Create a JWT payload
        $payload = [Ordered]@{
            'iss' = "$($AppId)"
            'sub' = "$($AppId)"
            'aud' = "https://login.microsoftonline.com/$($TenantID)/oauth2/token"
            'exp' = ($currentUnixTimestamp + 3600) # Expires in 1 hour
            'nbf' = ($currentUnixTimestamp - 300) # Not before 5 minutes ago
            'iat' = $currentUnixTimestamp
            'jti' = [Guid]::NewGuid().ToString()
        } | ConvertTo-Json
        $base64Payload = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($payload)).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # This also supports CNG instead of only CAPI 
        $rsaPrivate = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        $signatureInput = "$base64Header.$base64Payload"
        $bytesToSign = [Text.Encoding]::UTF8.GetBytes($signatureInput)
        $hashAlgorithm = [System.Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        $signature = $rsaPrivate.SignData($bytesToSign, $hashAlgorithm, $padding)
        $base64Signature = [System.Convert]::ToBase64String($signature).Replace('+', '-').Replace('/', '_').Replace('=', '')
        $jwtToken = "$base64Header.$base64Payload.$base64Signature"

        $createEntraAccessTokenBody = @{
            grant_type            = 'client_credentials'
            client_id             = $AppId
            client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion      = $jwtToken
            resource              = 'https://database.windows.net'
        }

        $createEntraAccessTokenSplatParams = @{
            Uri         = "https://login.microsoftonline.com/$($TenantID)/oauth2/token"
            Body        = $createEntraAccessTokenBody
            Method      = 'POST'
            ContentType = 'application/x-www-form-urlencoded'
            Verbose     = $false
            ErrorAction = 'Stop'
        }

        $createEntraAccessTokenResponse = Invoke-RestMethod @createEntraAccessTokenSplatParams
        Write-Output $createEntraAccessTokenResponse.access_token
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Invoke-SQLQuery {
    param(
        [parameter(Mandatory = $true)]
        $ConnectionString,

        [parameter(Mandatory = $false)]
        $AccessToken,

        [parameter(Mandatory = $false)]
        $Username,

        [parameter(Mandatory = $false)]
        $Password,

        [parameter(Mandatory = $true)]
        $SqlQuery,

        [parameter(Mandatory = $false)]
        [hashtable]$Parameters,

        [parameter(Mandatory = $true)]
        [ref]$Data
    )
    try {
        $Data.value = $null

        # Connect to the SQL server
        $SqlConnection = [System.Data.SqlClient.SqlConnection]::new()
        $SqlConnection.ConnectionString = "$ConnectionString"
        
        # Use AccessToken if provided, otherwise use SQL credentials
        if (-not[String]::IsNullOrEmpty($AccessToken)) {
            # Azure SQL authentication using AccessToken
            $SqlConnection.AccessToken = $AccessToken
        }
        elseif (-not[String]::IsNullOrEmpty($Username) -and -not[String]::IsNullOrEmpty($Password)) {
            # Local SQL authentication using credentials
            $securePassword = ConvertTo-SecureString -String $Password -AsPlainText -Force
            $credential = [System.Management.Automation.PSCredential]::new($Username, $securePassword)
            $credential.Password.MakeReadOnly()
            $sqlCredential = [System.Data.SqlClient.SqlCredential]::new($credential.username, $credential.password)
            $SqlConnection.Credential = $sqlCredential
        }
        
        $SqlConnection.Open()
        Write-Information "Successfully connected to SQL database"

        # Set the query
        $SqlCmd = [System.Data.SqlClient.SqlCommand]::new()
        $SqlCmd.Connection = $SqlConnection
        $SqlCmd.CommandText = $SqlQuery

        # Pass values as parameters so they never become part of the SQL text
        foreach ($key in $Parameters.Keys) {
            $value = if ($null -eq $Parameters[$key]) { [System.DBNull]::Value } else { $Parameters[$key] }
            $null = $SqlCmd.Parameters.AddWithValue("@$key", $value)
        }

        # Set the data adapter
        $SqlAdapter = [System.Data.SqlClient.SqlDataAdapter]::new()
        $SqlAdapter.SelectCommand = $SqlCmd

        # Set the output with returned data
        $DataSet = [System.Data.DataSet]::new()
        $null = $SqlAdapter.Fill($DataSet)

        # Set the output with returned data
        $Data.value = $DataSet.Tables[0] | Select-Object -Property * -ExcludeProperty RowError, RowState, Table, ItemArray, HasErrors
    }
    catch {
        $Data.Value = $null
        throw $_
    }
    finally {
        if ($SqlConnection.State -eq "Open") {
            $SqlConnection.close()
            Write-Information "Successfully disconnected from SQL database"
        }
    }
}
#endregion functions

try {
    $actionMessage = "initializing connection to SQL database"
    
    if ($actionContext.configuration.azureSqlAuthentication -eq $true) {
        $certificate = Get-MSEntraCertificate -CertificateBase64String $actionContext.configuration.azureSqlAppCertificateBase64String -CertificatePassword $actionContext.configuration.azureSqlAppCertificatePassword
        $accessToken = Get-MSEntraAccessToken -Certificate $certificate -TenantID $actionContext.configuration.azureSqlTenantID -AppId $actionContext.configuration.azureSqlAppId
    }
    else {
        $accessToken = $null
    }

    # Verify account reference
    $actionMessage = "verifying account reference"
    if ([string]::IsNullOrEmpty($($actionContext.References.Account))) {
        throw "The account reference could not be found"
    }

    foreach ($attributeName in $attributeNames) {
        # Check if attribute is in table
        $actionMessage = "querying row in table [$table] where [attributeName] = [$($attributeName)] AND [employeeID] = [$($actionContext.References.Account)]"

        $querySelect = "SELECT * FROM [$table] WHERE [attributeName] = @attributeName AND [employeeId] = @employeeId"

        $querySelectSplatParams = @{
            ConnectionString = $actionContext.configuration.connectionString
            AccessToken      = $accessToken
            Username         = $actionContext.configuration.username
            Password         = $actionContext.configuration.password
            SqlQuery         = $querySelect
            Parameters       = @{ attributeName = $attributeName; employeeId = $actionContext.References.Account }
            ErrorAction      = "Stop"
        }

        $querySelectResult = [System.Collections.ArrayList]::new()
        Invoke-SQLQuery @querySelectSplatParams -Data ([ref]$querySelectResult) -verbose:$false

        $selectRowCount = ($querySelectResult | measure-object).count
        Write-Information "Queried row in table [$table] where [attributeName] = [$($attributeName)] AND [employeeID] = [$($actionContext.References.Account)]. Result count: $selectRowCount"

        foreach ($dbCurrentRow in $querySelectResult) {
            if ([string]::IsNullOrEmpty($dbCurrentRow.whenDeleted)) {
                $action = "Update"
            }
            else {
                $action = "WhenDeletedAlreadySet"
            }
        
            switch ($action) {
                "Update" {
                    # Update row
                    $actionMessage = "updating [whenDeleted] and [whenUpdated] for row in table [$table] where [$($attributeName)] = [$($dbCurrentRow.attributeValue)] AND [employeeID] = [$($actionContext.References.Account)]"
                    
                    # Create new object for update
                    $updateObject = [PSCustomObject]@{
                        whenDeleted = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss.fff")
                        whenUpdated = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss.fff")
                    }

                    # Build SET clause from updateObject properties (values are passed as parameters)
                    $queryUpdateSet = (($updateObject.PSObject.Properties | ForEach-Object { "[$($_.Name)]=@$($_.Name)" }) -join ', ')
                    $queryUpdate = "UPDATE [$table] SET $queryUpdateSet WHERE [attributeName] = @attributeName AND [attributeValue] = @attributeValue AND [employeeId] = @employeeId"
                    $queryUpdateParameters = @{ attributeName = $attributeName; attributeValue = $dbCurrentRow.attributeValue; employeeId = $actionContext.References.Account }
                    $updateObject.PSObject.Properties | ForEach-Object { $queryUpdateParameters[$_.Name] = $_.Value }

                    $queryUpdateSplatParams = @{
                        ConnectionString = $actionContext.configuration.connectionString
                        AccessToken      = $accessToken
                        Username         = $actionContext.configuration.username
                        Password         = $actionContext.configuration.password
                        SqlQuery         = $queryUpdate
                        Parameters       = $queryUpdateParameters
                        ErrorAction      = "Stop"
                    }

                    if (-not($actioncontext.dryRun -eq $true)) {
                        $queryUpdateResult = [System.Collections.ArrayList]::new()
                        Invoke-SQLQuery @queryUpdateSplatParams -Data ([ref]$queryUpdateResult)

                        $outputContext.auditlogs.Add([PSCustomObject]@{
                                # Action  = "" # Optional
                                Message = "Updated [whenDeleted] to [$($updateObject.whenDeleted)] for row in table [$table] where [$($attributeName)] = [$($dbCurrentRow.attributeValue)] AND [employeeID] = [$($actionContext.References.Account)]."
                                IsError = $false
                            })
                    }
                    else {
                        Write-Warning "DryRun: Would update [whenDeleted] to [$($updateObject.whenDeleted)] for row in table [$table] where [$($attributeName)] = [$($dbCurrentRow.attributeValue)] AND [employeeID] = [$($actionContext.References.Account)]."
                    }

                    break
                }

                "WhenDeletedAlreadySet" {
                    $actionMessage = "skipping updating row in table [$table] where [$($attributeName)] = [$($dbCurrentRow.attributeValue)] AND [employeeID] = [$($actionContext.References.Account)]"

                    $outputContext.auditlogs.Add([PSCustomObject]@{
                            # Action  = "" # Optional
                            Message = "Skipped updating row in table [$table] where [$($attributeName)] = [$($dbCurrentRow.attributeValue)] AND [employeeID] = [$($actionContext.References.Account)]. reason: [whenDeleted] is already set."
                            IsError = $false
                        })

                    break
                }
            }
        }
    }
}
catch {
    $ex = $PSItem

    $auditMessage = "Error $($actionMessage). Error: $($ex.Exception.Message)"
    $warningMessage = "Error at Line [$($ex.InvocationInfo.ScriptLineNumber)]: $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"

    Write-Warning $warningMessage

    $outputContext.auditlogs.Add([PSCustomObject]@{
            # Action  = "" # Optional
            Message = $auditMessage
            IsError = $true
        })
}
finally {
    # Check if auditLogs contains errors, if no errors are found, set success to true
    if (-not($outputContext.auditlogs.IsError -contains $true)) {
        $outputContext.success = $true
    }
}