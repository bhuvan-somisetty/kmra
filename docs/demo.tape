Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1300
Set Height 760
Set Theme "Dracula"
Set TypingSpeed 40ms

Hide
Type "export PATH=$PWD/bin:$PATH && clear"
Enter
Show

Type "kmra rules"
Enter
Sleep 3s

Type "clear && kmra scan -p examples/manifests/vulnerable-pod.yaml"
Enter
Sleep 6s

Type "clear && kmra scan -p examples/manifests/secure-deployment.yaml"
Enter
Sleep 4s

Type "clear && kmra benchmark --count 1000"
Enter
Sleep 4s
