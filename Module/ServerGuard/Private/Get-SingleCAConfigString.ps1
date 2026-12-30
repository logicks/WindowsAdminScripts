function Get-SingleCAConfigString
{
	# The config string of one CA, picked with a CertificateAuthority.Config constant (0 default, 1 prompt, 3 local,
	# 4 local with its service running).
	param([int]$Constant)
	if ($Constant -eq 4)
	{
		# GetConfig only says "No more data is available" when the service is stopped, so check it here.
		$service = $null
		try { $service = Get-Service -Name CertSvc -ErrorAction Stop }
		catch
		{
			if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*')
			{
				throw 'The CertSvc service is not installed on this computer, so it has no local CA'
			}
			Write-Verbose "Could not check the CertSvc service: $($_.Exception.Message)"
		}
		if ($null -ne $service -and [string]$service.Status -ne 'Running')
		{
			throw "The CertSvc service on this computer is not running. Its status is $($service.Status)"
		}
	}
	$certConfig = New-Object -ComObject CertificateAuthority.Config
	try { return [string]$certConfig.GetConfig($Constant) }
	finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
}
