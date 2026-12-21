rule silentnet_fabric_impostor
{
    meta:
        description = "SilentNet-style impostor: classes under net/fabric/ imitating the real net/fabricmc/ namespace"
        severity = "high"
        reference = "typosquatted Fabric namespace used to blend malicious classes into a mod"
    strings:
        $fake = "net/fabric/" ascii
        $real = "net/fabricmc/" ascii
    condition:
        $fake and not $real
}
