rule discord_webhook_exfil
{
    meta:
        description = "Discord webhook URL embedded in a mod, a common token/credential exfiltration sink"
        severity = "high"
        reference = "generic Discord-webhook stealer pattern"
    strings:
        $wh1 = "discord.com/api/webhooks/" nocase
        $wh2 = "discordapp.com/api/webhooks/" nocase
        $wh3 = "ptb.discord.com/api/webhooks/" nocase
    condition:
        any of them
}
