/*
    PDFeye YARA rules
    =================

    Usage:
        python pdfeye.py document.pdf --yara pdf_yara_rules.yar

    PDFeye runs these rules twice: on the original file and on a decoded copy of
    it, where compressed streams and scripts are readable. Images and fonts are
    not included in the decoded copy.

    PDFeye already analyses the structure of the PDF by itself. These rules only
    add checks on the CONTENT, and each one follows two principles:
      - never match a normal PDF feature (compression, links, forms...);
      - never use very short binary patterns: two or three bytes appear by
        chance in almost any compressed file.

    The 'severity' of a rule decides how many points PDFeye adds:
      low = 1 (unusual), medium = 4 (suspicious), high = 10 (likely malicious)

    A match is a reason to investigate, not a proof.
*/

/*
    Acrobat JavaScript functions with well-known vulnerabilities.
    util.printf is only reported with a huge field width, as used by
    CVE-2008-2992; the normal use, such as "%.2f", is ignored.
*/
rule PDF_JavaScript_Exploit
{
    meta:
        description = "JavaScript using known Acrobat exploits"
        severity = "high"
        reference = "CVE-2007-5659, CVE-2008-2992, CVE-2009-0927, CVE-2009-1493, CVE-2009-4324"

    strings:
        $pdf = "%PDF-"
        $collab1 = "Collab.collectEmailInfo" nocase
        $collab2 = "Collab.getIcon" nocase
        $media = "media.newPlayer" nocase
        $spell = "spell.customDictionaryOpen" nocase
        $printf = /util\.printf\s{0,4}\(\s{0,4}["']%[0-9]{4,}/ nocase

    condition:
        $pdf in (0..1024) and any of ($collab*, $media, $spell, $printf)
}

/*
    Heap spraying: memory is filled with repeated values and machine code,
    written in JavaScript as %uXXXX or \uXXXX. The repetition is required, so a
    single code does not match.
*/
rule PDF_Heap_Spray
{
    meta:
        description = "Encoded shellcode or heap spray in a script"
        severity = "high"

    strings:
        $pdf = "%PDF-"
        $spray1 = /(%u0c0c|%u9090|%u0a0a|%u4141){2}/ nocase
        $spray2 = /(\\u0c0c|\\u9090|\\u0a0a|\\u4141){2}/ nocase
        $long = /(%u[0-9a-f]{4}){16}/ nocase

    condition:
        $pdf in (0..1024) and any of ($spray*, $long)
}

/*
    Windows program inside the PDF. "MZ" alone is only two letters, so the text
    found at the beginning of every Windows program is required close to it.
*/
rule PDF_Embedded_Windows_Program
{
    meta:
        description = "Windows program inside the PDF"
        severity = "high"

    strings:
        $pdf = "%PDF-"
        $program = /MZ[\x00-\xff]{38,200}This program (cannot|must) be run/

    condition:
        $pdf in (0..1024) and $program
}

/*
    Command line that downloads or hides something, in a PDF able to run
    actions. Requiring the action avoids matching manuals about PowerShell.
*/
rule PDF_Malicious_Command
{
    meta:
        description = "Command line typical of a malware downloader"
        severity = "high"

    strings:
        $pdf = "%PDF-"
        $launch = "/Launch"
        $script = "/JavaScript"
        $ps1 = /powershell(\.exe)?\s[^\r\n]{0,200}(-e(nc|ncodedcommand)?\s|-w(indowstyle)?\s+hidden|downloadstring|downloadfile|invoke-webrequest|\biex\b)/ nocase
        $cmd = /cmd(\.exe)?\s{1,4}\/[ck]\s/ nocase
        $mshta = /mshta(\.exe)?\s{1,4}(https?:|javascript:|vbscript:)/ nocase
        $certutil = /certutil(\.exe)?\s[^\r\n]{0,80}-(urlcache|decode)/ nocase

    condition:
        $pdf in (0..1024) and ($launch or $script) and any of ($ps1, $cmd, $mshta, $certutil)
}

/*
    Script that writes an attachment to disk and opens it (nLaunch 1 or 2).
*/
rule PDF_Attachment_Dropper
{
    meta:
        description = "Script that extracts and opens an attachment"
        severity = "high"

    strings:
        $pdf = "%PDF-"
        $drop = /exportDataObject\s{0,4}\([^)]{0,300}nLaunch\s{0,4}:\s{0,4}[12]/ nocase

    condition:
        $pdf in (0..1024) and $drop
}

/*
    Office document with macros stored as an attachment. File names inside an
    Office document are not compressed, so vbaProject.bin is always visible.
*/
rule PDF_Office_Macros
{
    meta:
        description = "Attached Office document with macros"
        severity = "medium"

    strings:
        $pdf = "%PDF-"
        $macros = "vbaProject.bin"
        $attachment = "/EmbeddedFile"

    condition:
        $pdf in (0..1024) and $macros and $attachment
}
