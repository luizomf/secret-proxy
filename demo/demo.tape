# The Waits are the demo's checks: no gif unless the thief finds only the
# placeholder, in .env and in the environment, and gets a 401 with it, and
# the same variable gets you a 200.
Output "/tmp/demo.gif"

Set Shell bash
Set FontSize 22
Set Width 1200
Set Height 560
Set Padding 24
Set Framerate 20
Set TypingSpeed 40ms
Set Theme "Catppuccin Mocha"

Hide
Type `eval "$(secret-proxy env)"; clear`
Enter
Sleep 1s
Show

Sleep 300ms
Type "# one of this app's packages steals API keys"
Enter
Sleep 300ms
Type "node app.js"
Sleep 300ms
Enter
Wait+Screen@20s /\.env: ACME_API_KEY=proxymanaged/
Wait+Screen@20s /env:  ACME_API_KEY=proxymanaged/
Wait+Screen@20s /tried it on the API: 401/
Sleep 2s
Enter
Type "# the same variable, in your own request"
Enter
Type@20ms `curl -i https://api.acme.example/me -H "Authorization: Bearer $ACME_API_KEY"`
Sleep 300ms
Enter
Wait+Screen@10s /HTTP.1.1 200 OK/
Sleep 3s
