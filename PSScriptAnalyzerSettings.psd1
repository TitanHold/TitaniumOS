@{
    Severity = @('Error', 'Warning')
    ExcludeRules = @(
        # GCP operator wrapper intentionally emits structured console status via Write-Host.
        'PSAvoidUsingWriteHost',
        # Public CLI parameter -Profile is part of titaniumos-gcp.ps1's documented interface.
        'PSAvoidAssignmentToAutomaticVariable',
        # Resolve-ExtraDiskNames is pinned by tests/unit/test_gcp_ephemeral_guards.py.
        'PSUseSingularNouns',
        # Public CLI switch -Hyperv intentionally defaults to $true (-Hyperv:$false to disable).
        'PSAvoidDefaultValueSwitchParameter'
    )
    Rules = @{
        PSUseCompatibleSyntax = @{
            Enable = $true
            TargetVersions = @('5.1', '7.4')
        }
        PSAvoidUsingCmdletAliases = @{
            Enable = $true
        }
        PSAvoidUsingPlainTextForPassword = @{
            Enable = $true
        }
        PSAvoidUsingConvertToSecureStringWithPlainText = @{
            Enable = $true
        }
    }
}
