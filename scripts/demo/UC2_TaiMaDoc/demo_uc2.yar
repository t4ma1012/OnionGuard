rule SOAR_UC2_Demo_Dropper
{
    meta:
        description = "Mau demo vo hai cua UC2 (NT534)"
        author = "Nhom 17"
    strings:
        $marker = "SOAR-UC-A harmless demo sample" ascii
    condition:
        uint16(0) == 0x5A4D and #marker >= 5
}
