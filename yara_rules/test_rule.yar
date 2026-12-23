rule SENTINEL_X_YARA_TEST
{
    meta:
        description = "Benign test rule for SENTINEL-X"
        author = "SENTINEL-X"
    strings:
        $marker = "SENTINEL_X_YARA_TEST"
    condition:
        $marker
}
