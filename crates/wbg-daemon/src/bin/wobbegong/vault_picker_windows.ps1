using namespace System.Windows.Forms

$ErrorActionPreference = 'Stop'
if (-not [Environment]::UserInteractive) { exit 2 }

Add-Type -AssemblyName System.Windows.Forms
$utf8 = [System.Text.UTF8Encoding]::new($false)
$requestReader = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8)
$responseWriter = [System.IO.StreamWriter]::new([Console]::OpenStandardOutput(), $utf8)
$responseWriter.AutoFlush = $true
$request = ConvertFrom-Json -InputObject ($requestReader.ReadToEnd())

function Select-Vault($request) {
    $form = [Form]::new()
    try {
        $form.Text = 'Choose a Wobbegong vault'
        $form.Width = 800
        $form.Height = 350
        $form.StartPosition = 'CenterScreen'
        $form.AutoScaleMode = 'Dpi'

        $prompt = [Label]::new()
        $prompt.Text = [string]$request.prompt
        $prompt.AutoSize = $true
        $prompt.Dock = 'Top'

        $vaults = [ListBox]::new()
        $vaults.Dock = 'Fill'
        $vaults.HorizontalScrollbar = $true
        $vaults.AccessibleName = 'Vault folders'
        foreach ($folder in $request.vaults) {
            $null = $vaults.Items.Add([string]$folder)
        }

        $buttons = [FlowLayoutPanel]::new()
        $buttons.Dock = 'Bottom'
        $buttons.AutoSize = $true
        $buttons.FlowDirection = 'RightToLeft'
        $cancel = [Button]::new()
        $cancel.Text = 'Cancel'
        $cancel.DialogResult = 'Cancel'
        $open = [Button]::new()
        $open.Text = 'Open vault'
        $open.AutoSize = $true
        $open.DialogResult = 'OK'
        $open.Enabled = $false
        $browse = [Button]::new()
        $browse.Text = 'Browse for a folder'
        $browse.AutoSize = $true
        $browse.DialogResult = 'Retry'
        $vaults.add_SelectedIndexChanged({ $open.Enabled = $vaults.SelectedIndex -ge 0 })
        $buttons.Controls.Add($cancel)
        $buttons.Controls.Add($open)
        $buttons.Controls.Add($browse)
        $form.AcceptButton = $open
        $form.CancelButton = $cancel
        $form.Controls.Add($vaults)
        $form.Controls.Add($buttons)
        $form.Controls.Add($prompt)

        switch ($form.ShowDialog()) {
            'OK' { $responseWriter.Write([string]$vaults.SelectedIndex) }
            'Retry' { $responseWriter.Write('browse') }
        }
    } finally {
        $form.Dispose()
    }
}

switch ($request.action) {
    'offer' {
        $prompt = $request.prompt + "`n`nFind an existing vault? Choose No to go to the login screen."
        $choice = [MessageBox]::Show($prompt, 'Find your Wobbegong vault', 'YesNo', 'Question')
        if ($choice -eq 'Yes') { $responseWriter.Write('find') }
    }
    'list' { Select-Vault $request }
    'folder' {
        $picker = [FolderBrowserDialog]::new()
        try {
            $picker.Description = 'Choose your vault folder or a folder to search'
            $picker.ShowNewFolderButton = $false
            if ($picker.ShowDialog() -eq 'OK') { $responseWriter.Write($picker.SelectedPath) }
        } finally {
            $picker.Dispose()
        }
    }
    'search-problem' {
        $null = [MessageBox]::Show([string]$request.prompt, [string]$request.title, 'OK', 'Warning')
    }
    'remember' {
        $choice = [MessageBox]::Show(
            'Remember this vault for future launches? Choose No to open it once.',
            'Open the selected vault', 'YesNoCancel', 'Question', 'Button2')
        if ($choice -eq 'Yes') { $responseWriter.Write('remember') }
        if ($choice -eq 'No') { $responseWriter.Write('once') }
    }
    'not-remembered' {
        $null = [MessageBox]::Show(
            'Wobbegong will open the selected folder once. Check that your configuration folder is writable.',
            'Could not remember the vault', 'OK', 'Warning')
    }
    default { exit 2 }
}
