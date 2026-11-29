import "pe"

rule Y1_Run_Key_Export {
    meta:
        technique = "T1547.001"
        description = "Registry export names the per-user Run key and an executable target."
        false_positive = "Authorized startup programs and inventory exports."
    strings:
        $header = "Windows Registry Editor Version 5.00" ascii wide
        $run = "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]" ascii wide nocase
        $exe = ".exe" ascii wide nocase
    condition:
        all of them
}

rule Y2_UPX_PE_Sections {
    meta:
        technique = "T1027.002"
        description = "A PE file has the conventional UPX0 and UPX1 section names."
        false_positive = "Legitimate UPX-compressed utilities."
    condition:
        pe.is_pe and pe.section_index("UPX0") >= 0 and pe.section_index("UPX1") >= 0
}

rule Y3_Empty_Executable_PE_Section {
    meta:
        technique = "T1027.002"
        description = "Executable section reserves at least 4 KiB in memory with no raw bytes."
        false_positive = "Some legitimate packers and unusual linkers."
    condition:
        pe.is_pe and for any s in pe.sections : (
            s.virtual_size >= 4096 and s.raw_data_size == 0 and
            (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0
        )
}
