rule fractureiser_multistage_dropper
{
    meta:
        description = "Fractureiser-style multi-stage dropper: hidden stage fetched and class-loaded at runtime"
        severity = "high"
        reference = "Minecraft Fractureiser mod-supply-chain infection (2023)"
    strings:
        $url    = "http://" nocase
        $ip     = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/
        $load   = "defineClass" ascii
        $url2   = "URLClassLoader" ascii
        $stage  = "javaagent" nocase
        $hidden = ".ref" ascii
    condition:
        ($load or $url2) and ($url or $ip) and ($stage or $hidden)
}
