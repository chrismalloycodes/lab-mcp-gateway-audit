Output tapes/out/case_a_cve_baseline.gif
Set FontSize 14
Set Width 1100
Set Height 680
Set Theme "TokyoNight"
Type "make reset CASE=a && make demo CASE=a"
Enter
Sleep 3s
Type "make fix CASE=a"
Enter
Sleep 3s
Type "make verify CASE=a"
Enter
Sleep 4s
