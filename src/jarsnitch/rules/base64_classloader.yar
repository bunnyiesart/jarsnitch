rule base64_to_classloader
{
    meta:
        description = "Base64-decoded blob fed into a class loader: hallmark of a packed in-memory payload"
        severity = "high"
        reference = "generic base64 -> defineClass staging"
    strings:
        $b64a = "java/util/Base64" ascii
        $b64b = "getDecoder" ascii
        $b64c = "base64" nocase
        $load1 = "defineClass" ascii
        $load2 = "URLClassLoader" ascii
    condition:
        (any of ($b64*)) and (any of ($load*))
}
