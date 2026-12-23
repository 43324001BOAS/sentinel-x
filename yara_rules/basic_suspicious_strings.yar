rule SENTINEL_Suspicious_Script_Indicators
{
    meta:
        description = "Generic suspicious script strings; triage only, not a malware verdict"
        author = "SENTINEL-X"
    strings:
        $ps = "powershell -enc" nocase
        $wsh = "WScript.Shell" nocase
        $rundll = "rundll32" nocase
        $eval = "eval(" nocase
    condition:
        2 of them
}
