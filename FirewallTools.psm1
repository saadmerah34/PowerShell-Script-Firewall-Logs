# ==========================================
# MODULE : Firewalltools
# COURS  : CR431 - Introduction à PowerShell
# ==========================================
#
# DESCRIPTION
#   Module PowerShell permettant de lire, filtrer et résumer les journaux
#   d'un pare-feu (format cle="valeur") et les journaux Pi-hole (dnsmasq),
#   puis d'associer les adresses IP de destination à leur nom de domaine (FQDN).
#
# FONCTIONS DU MODULE
#   1. Import-FWLog       : Lit un journal Firewall ou Pi-hole et le convertit en objets.
#   2. Search-FWLog       : Filtre les journaux du pare-feu selon plusieurs critères.
#   3. Get-FWSummary      : Produit un résumé statistique du journal du pare-feu.
#   4. Get-FWTopSourceIP  : Affiche les adresses IP sources les plus actives.
#   5. Get-FQDNMap        : Construit la correspondance IPv4 -> FQDN à partir du journal Pi-hole.
#   6. Get-FQDN           : Retourne le ou les FQDN associés à une adresse IPv4 donnée.
#   7. Export-FWReport    : Exporte un rapport résumé (statistiques et Top 20) dans un fichier CSV.
#
# UTILISATION RAPIDE
#   Import-Module .\Firewalltools.psd1
#   Get-Command -Module Firewalltools
#   Get-Help Import-FWLog -Examples
# ==========================================


# ------------------------------------------
# FONCTION 1 : Lire les journaux Firewall ou Pihol
# ------------------------------------------
function Import-FWLog  {
    <#
    .SYNOPSIS
        Lit un journal Firewall ou Pi-hole et le convertit en objets PowerShell.

    .DESCRIPTION
        La fonction lit la première ligne du fichier pour détecter le type de journal :
          - si elle contient log_type="Firewall", le fichier est traité comme un journal du pare-feu ;
          - si elle contient "dnsmasq", le fichier est traité comme un journal Pi-hole.
        Chaque ligne est ensuite transformée en objet (PSCustomObject) avec des
        propriétés faciles à filtrer, trier et exporter.

    .PARAMETER Path
        Chemin du fichier journal à lire (obligatoire).

    .OUTPUTS
        Firewall : LogType, Time, SourceIP, DestinationIP, DestinationPort, User,
                   RuleName, Action, Protocol, Application, RawLine
        Pi-hole  : LogType, Event (Query, Reply, HostName, Other), Query, Domain,
                   ClientIP, Answer, RawLine

    .EXAMPLE
        Import-FWLog -Path .\firewall.log

        Lit le journal du pare-feu et affiche toutes les entrées sous forme d'objets.

    .EXAMPLE
        Import-FWLog -Path .\pihole.log | Where-Object Event -eq 'Query' | Select-Object -First 10

        Affiche les 10 premières requêtes DNS du journal Pi-hole.

    .EXAMPLE
        Import-FWLog -Path .\firewall.log | Format-Table Time, SourceIP, DestinationIP, Action

        Affiche seulement quelques colonnes du journal du pare-feu sous forme de tableau.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    try {
        # Verifie si le fichier existe.
        if (-not (Test-Path $Path)) {
            throw "File not found: $Path"
        }

        # Lit la premiere ligne pour detecter le type de log.
        $firstLine = Get-Content -Path $Path -TotalCount 1

        if ($firstLine -match 'log_type="Firewall"') {
            $logType = "Firewall"
        }
        elseif ($firstLine -match "dnsmasq") {
            $logType = "PiHole"
        }
        else {
            $logType = "Unknown"
        }

        # ---- Traitement d'un journal du pare-feu ----
        if ($logType -eq "Firewall") {

            $logs = Get-Content -Path $Path | ForEach-Object {

                $line = $_
                $data = @{}

                # Extrait les champs du format cle="valeur" ou cle=valeur.
                $keyValuePairs = [regex]::Matches($line, '(\w+)=("[^"]*"|\S+)')

                # Range chaque paire cle/valeur dans la table $data (sans les guillemets).
                foreach ($pair in $keyValuePairs) {
                    $key = $pair.Groups[1].Value
                    $value = $pair.Groups[2].Value.Trim('"')
                    $data[$key] = $value
                }

                # Cree un objet avec les champs utiles du journal.
                [PSCustomObject]@{
                    LogType         = "Firewall"
                    Time            = $data["timestamp"]
                    SourceIP        = $data["src_ip"]
                    DestinationIP   = $data["dst_ip"]
                    DestinationPort = $data["dst_port"]
                    User            = $data["user_name"]
                    RuleName        = $data["fw_rule_name"]
                    Action          = $data["log_subtype"]
                    Protocol        = $data["protocol"]
                    Application     = $data["app_name"]
                    RawLine         = $line
                }
            }

            return $logs
        }

        # ---- Traitement d'un journal Pi-hole ----
        elseif ($logType -eq "PiHole") {

            $logs = Get-Content -Path $Path | ForEach-Object {

                $line = $_

                # Requete DNS. Exemple : query[A] google.com from 192.168.1.10
                if ($line -match 'query\[(.*?)\]\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)') {
                    [PSCustomObject]@{
                        LogType  = "PiHole"
                        Event    = "Query"
                        Query    = $matches[1]
                        Domain   = $matches[2]
                        ClientIP = $matches[3]
                        Answer   = $null
                        RawLine  = $line
                    }
                }
                # Reponse DNS. Exemple : reply google.com is 142.250.65.78
                elseif ($line -match 'reply\s+(\S+)\s+is\s+(\S+)') {
                    [PSCustomObject]@{
                        LogType  = "PiHole"
                        Event    = "Reply"
                        Query    = $null
                        Domain   = $matches[1]
                        ClientIP = $null
                        Answer   = $matches[2]
                        RawLine  = $line
                    }
                }
                # Nom d'hote local. Exemple : 192.168.1.10 is pc-saad
                elseif ($line -match '(\d+\.\d+\.\d+\.\d+)\s+is\s+(\S+)') {
                    [PSCustomObject]@{
                        LogType  = "PiHole"
                        Event    = "HostName"
                        Query    = $null
                        Domain   = $matches[2]
                        ClientIP = $matches[1]
                        Answer   = $matches[2]
                        RawLine  = $line
                    }
                }
                # Toute autre ligne : conservee telle quelle dans RawLine.
                else {
                    [PSCustomObject]@{
                        LogType  = "PiHole"
                        Event    = "Other"
                        Query    = $null
                        Domain   = $null
                        ClientIP = $null
                        Answer   = $null
                        RawLine  = $line
                    }
                }
            }

            return $logs
        }

        # ---- Type de journal non reconnu ----
        else {
            throw "Unknown log type. This function only supports the provided Firewall and Pi-hole logs."
        }
    }
    catch {
        Write-Error "Import-FWLog failed: $_"
    }
}


# ------------------------------------------
# FONCTION 2 : Filtrer les journaux du pare-feu selon plusieurs criteres
# ------------------------------------------
function Search-FWLog {
    <#
    .SYNOPSIS
        Filtre les journaux du pare-feu selon plusieurs critères.

    .DESCRIPTION
        La fonction importe le journal avec Import-FWLog, garde seulement les entrées
        de type Firewall, puis applique les filtres fournis. Les filtres peuvent être
        combinés ; seuls ceux qui sont indiqués sont appliqués.
          - SourceIP, DestinationIP, DestinationPort : correspondance exacte ;
          - User, RuleName : correspondance partielle (le texte peut être n'importe où).

    .PARAMETER Path
        Chemin du journal du pare-feu (obligatoire).

    .PARAMETER SourceIP
        Adresse IP source recherchée.

    .PARAMETER DestinationIP
        Adresse IP de destination recherchée.

    .PARAMETER DestinationPort
        Port de destination recherché.

    .PARAMETER User
        Nom d'utilisateur (ou une partie du nom).

    .PARAMETER RuleName
        Nom de la règle du pare-feu (ou une partie du nom).

    .EXAMPLE
        Search-FWLog -Path .\firewall.log -SourceIP 192.168.1.10

        Affiche toutes les connexions provenant de l'adresse 192.168.1.10.

    .EXAMPLE
        Search-FWLog -Path .\firewall.log -DestinationPort 443 -User saad

        Affiche les connexions HTTPS (port 443) dont l'utilisateur contient « saad ».

    .EXAMPLE
        Search-FWLog -Path .\firewall.log -RuleName "Internet" | Measure-Object

        Compte le nombre d'entrées dont le nom de la règle contient « Internet ».
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [string]$SourceIP,
        [string]$DestinationIP,
        [int]$DestinationPort,
        [string]$User,
        [string]$RuleName
    )

    try {
        # Importe les logs avec la premiere fonction.
        $logs = Import-FWLog -Path $Path

        # Garde seulement les logs de type Firewall.
        $logs = $logs | Where-Object { $_.LogType -eq "Firewall" }

        # Applique seulement les filtres fournis par l'utilisateur.
        # $PSBoundParameters.Keys contient le nom des parametres utilises.
        switch ($PSBoundParameters.Keys) {

            # Filtre par IP source (correspondance exacte).
            'SourceIP' {
                $logs = $logs | Where-Object { $_.SourceIP -eq $SourceIP }
            }

            # Filtre par IP de destination (correspondance exacte).
            'DestinationIP' {
                $logs = $logs | Where-Object { $_.DestinationIP -eq $DestinationIP }
            }

            # Filtre par port de destination (converti en nombre pour comparer).
            'DestinationPort' {
                $logs = $logs | Where-Object { [int]$_.DestinationPort -eq $DestinationPort }
            }

            # Filtre par utilisateur (correspondance partielle).
            'User' {
                $logs = $logs | Where-Object { $_.User -like "*$User*" }
            }

            # Filtre par nom de regle (correspondance partielle).
            'RuleName' {
                $logs = $logs | Where-Object { $_.RuleName -like "*$RuleName*" }
            }
        }

        return $logs
    }
    catch {
        Write-Error "Search-FWLog failed: $_"
    }
}


# ------------------------------------------
# FONCTION 3 : Resume statistique du journal du pare-feu
# ------------------------------------------
function Get-FWSummary {
    <#
    .SYNOPSIS
        Produit un résumé statistique d'un journal du pare-feu.

    .DESCRIPTION
        La fonction importe le journal, garde seulement les entrées Firewall et
        retourne un objet qui contient :
          - le fichier analysé et le nombre total d'événements ;
          - le premier et le dernier événement (période couverte) ;
          - le nombre d'IP sources, d'IP de destination et d'utilisateurs uniques ;
          - le nombre de connexions permises (Allowed) et bloquées (Denied) ;
          - la répartition par action et par protocole ;
          - les règles les plus utilisées (selon le paramètre Top).

    .PARAMETER Path
        Chemin du journal du pare-feu (obligatoire).

    .PARAMETER Top
        Nombre de règles à afficher dans TopRules (entre 1 et 50, 5 par défaut).

    .EXAMPLE
        Get-FWSummary -Path .\firewall.log

        Affiche le résumé du journal avec les 5 règles les plus utilisées.

    .EXAMPLE
        Get-FWSummary -Path .\firewall.log -Top 10 | Format-List

        Affiche le résumé en liste avec les 10 règles les plus utilisées.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [ValidateRange(1, 50)]
        [int]$Top = 5
    )

    try {
        # Importe les logs et garde seulement les entrées Firewall.
        $logs = Import-FWLog -Path $Path |
                Where-Object { $_.LogType -eq "Firewall" }

        # Arrete si aucune entree Firewall n'a ete trouvee.
        if (-not $logs) {
            throw "No firewall entries found in: $Path"
        }

        # Petite fonction interne pour transformer un regroupement en texte lisible.
        # Exemple : "Allowed (120), Denied (30)"
        function Format-Group($Items, $Property, $Limit = 0) {
            $groups = $Items |
                      Where-Object { $_.$Property } |
                      Group-Object -Property $Property |
                      Sort-Object Count -Descending
            if ($Limit -gt 0) { $groups = $groups | Select-Object -First $Limit }
            ($groups | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ", "
        }

        # Période couverte par le journal.
        $times = $logs | Where-Object { $_.Time } | Sort-Object Time

        # Nombre de connexions permises et bloquées.
        $allowed = ($logs | Where-Object { $_.Action -match "allow" }).Count
        $denied  = ($logs | Where-Object { $_.Action -match "den|drop|block" }).Count

        # Construit l'objet de resume retourne a l'utilisateur.
        [PSCustomObject]@{
            File                 = (Resolve-Path $Path).Path
            TotalEvents          = $logs.Count
            FirstEvent           = $times[0].Time
            LastEvent            = $times[-1].Time
            UniqueSourceIPs      = ($logs.SourceIP      | Where-Object { $_ } | Sort-Object -Unique).Count
            UniqueDestinationIPs = ($logs.DestinationIP | Where-Object { $_ } | Sort-Object -Unique).Count
            UniqueUsers          = ($logs.User          | Where-Object { $_ } | Sort-Object -Unique).Count
            Allowed              = $allowed
            Denied               = $denied
            ByAction             = Format-Group $logs "Action"
            ByProtocol           = Format-Group $logs "Protocol"
            TopRules             = Format-Group $logs "RuleName" $Top
        }
    }
    catch {
        Write-Error "Get-FWSummary failed: $_"
    }
}


# ------------------------------------------
# FONCTION 4 : Afficher les adresses IP sources les plus actives
# ------------------------------------------
function Get-FWTopSourceIP {
    <#
    .SYNOPSIS
        Affiche les adresses IP sources les plus actives du journal du pare-feu.

    .DESCRIPTION
        La fonction regroupe les entrées Firewall par IP source, compte le nombre
        de connexions de chaque IP, trie du plus grand au plus petit et retourne
        les premières adresses.

    .PARAMETER Path
        Chemin du journal du pare-feu (obligatoire).

    .PARAMETER Top
        Nombre d'adresses IP à afficher (10 par défaut).

    .EXAMPLE
        Get-FWTopSourceIP -Path .\firewall.log

        Affiche les 10 adresses IP sources les plus actives.

    .EXAMPLE
        Get-FWTopSourceIP -Path .\firewall.log -Top 3

        Affiche seulement les 3 adresses IP sources les plus actives.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [int]$Top = 10
    )

    try {
        # Importe les logs avec la premiere fonction.
        $logs = Import-FWLog -Path $Path

        # Garde seulement les logs Firewall qui ont une IP source.
        $logs = $logs | Where-Object { $_.LogType -eq "Firewall" -and $_.SourceIP }

        # Regroupe par IP source, trie du plus grand au plus petit et garde les premiers.
        $topIPs = $logs |
            Group-Object -Property SourceIP |
            Sort-Object -Property Count -Descending |
            Select-Object -First $Top |
            ForEach-Object {
                [PSCustomObject]@{
                    SourceIP = $_.Name
                    Count    = $_.Count
                }
            }

        return $topIPs
    }
    catch {
        Write-Error "Get-FWTopSourceIP failed: $_"
    }
}


# ------------------------------------------
# FONCTION 5 : Construire la correspondance IP -> FQDN (journal Pi-hole)
# ------------------------------------------
function Get-FQDNMap {
    <#
    .SYNOPSIS
        Construit la correspondance entre les adresses IPv4 et les noms de domaine (FQDN)
        à partir d'un journal Pi-hole.

    .DESCRIPTION
        La fonction importe le journal Pi-hole avec Import-FWLog et garde seulement
        les réponses DNS (Event = Reply) qui contiennent un domaine. Pour chaque
        réponse dont la valeur est une adresse IPv4 valide (a.b.c.d, octets de 0 à 255),
        elle retourne un objet DestinationIP / FQDN. Les adresses IPv6 et les réponses
        qui ne sont pas des adresses IP (ex. <CNAME>, NXDOMAIN) sont ignorées.

    .PARAMETER Path
        Chemin du journal Pi-hole (obligatoire).

    .EXAMPLE
        Get-FQDNMap -Path .\pihole.log

        Affiche toutes les correspondances IP -> FQDN trouvées dans le journal.

    .EXAMPLE
        Get-FQDNMap -Path .\pihole.log | Sort-Object DestinationIP, FQDN -Unique

        Affiche les correspondances sans doublons, triées par adresse IP.

    .EXAMPLE
        $map = Get-FQDNMap -Path .\pihole.log
        Search-FWLog -Path .\firewall.log -SourceIP 192.168.1.10 |
            Select-Object Time, DestinationIP, DestinationPort,
                @{ Name = 'FQDN'; Expression = { $ip = $_.DestinationIP; ($map | Where-Object DestinationIP -eq $ip).FQDN | Select-Object -First 1 } }

        Ajoute le nom de domaine de chaque destination aux connexions de 192.168.1.10.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    # Importe le journal et garde seulement les reponses DNS qui ont un domaine.
    $replies = Import-FWLog -Path $Path -ErrorAction Stop |
        Where-Object {
            $_.LogType -eq 'PiHole' -and
            $_.Event -eq 'Reply' -and
            $_.Domain
        }

    # Expression reguliere d'une adresse IPv4 valide : a.b.c.d avec chaque octet entre 0 et 255.
    $ipv4Pattern = '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$'

    # Garde seulement les reponses qui sont des adresses IPv4.
    # Les adresses IPv6 (ex. 2607:f8b0::200e) et les autres reponses (<CNAME>, NXDOMAIN) sont ignorees.
    foreach ($reply in $replies) {
        if ($reply.Answer -match $ipv4Pattern) {
            [PSCustomObject]@{
                DestinationIP = $reply.Answer
                FQDN          = $reply.Domain
            }
        }
    }
}


# ------------------------------------------
# FONCTION 6 : Trouver le ou les FQDN d'une adresse IP
# ------------------------------------------
function Get-FQDN {
    <#
    .SYNOPSIS
        Retourne le ou les noms de domaine (FQDN) associés à une adresse IPv4.

    .DESCRIPTION
        La fonction utilise Get-FQDNMap pour lire le journal Pi-hole, garde
        seulement les correspondances de l'adresse IP demandée et retourne la
        liste des FQDN triée et sans doublons. Rien n'est retourné si l'IP
        n'apparaît pas dans le journal.

    .PARAMETER Path
        Chemin du journal Pi-hole (obligatoire).

    .PARAMETER IPAddress
        Adresse IPv4 à rechercher (obligatoire), au format a.b.c.d. Une adresse IPv6
        ou une adresse invalide (ex. 256.1.1.1) est refusée avec un message d'erreur.

    .EXAMPLE
        Get-FQDN -Path .\pihole.log -IPAddress 142.250.65.78

        Affiche les domaines qui ont été résolus vers 142.250.65.78 (ex. google.com).

    .EXAMPLE
        Search-FWLog -Path .\firewall.log -DestinationPort 443 |
            Select-Object -ExpandProperty DestinationIP -Unique |
            ForEach-Object { [PSCustomObject]@{ IP = $_; FQDN = (Get-FQDN -Path .\pihole.log -IPAddress $_) -join ', ' } }

        Affiche le nom de domaine de chaque destination HTTPS du journal du pare-feu.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        # Accepte seulement une adresse IPv4 valide (format a.b.c.d, octets de 0 a 255).
        [Parameter(Mandatory = $true)]
        [ValidateScript({
            if ($_ -match '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$') {
                $true
            }
            else {
                throw "Adresse IPv4 invalide : $_ (format attendu : a.b.c.d, ex. 142.250.65.78)"
            }
        })]
        [string]$IPAddress
    )

    # Cherche l'IP dans la correspondance et retourne les FQDN sans doublons.
    Get-FQDNMap -Path $Path |
        Where-Object DestinationIP -eq $IPAddress |
        Select-Object -ExpandProperty FQDN |
        Sort-Object -Unique
}


# ------------------------------------------
# FONCTION 7 : Exporter un rapport resume (Top 20) dans un fichier CSV
# ------------------------------------------
function Export-FWReport {
    <#
    .SYNOPSIS
        Crée un rapport résumé (statistiques et classements Top 20) d'un journal
        Firewall ou Pi-hole et l'exporte dans un fichier CSV.

    .DESCRIPTION
        La fonction importe le journal avec Import-FWLog, détecte son type, puis
        calcule les statistiques principales. Le rapport est écrit dans un seul
        fichier CSV avec les colonnes :
            Section, Rang, Element, Nombre, Pourcentage
        Chaque ligne est un élément d'une section (ex. une IP du Top IP sources),
        ce qui permet de filtrer et trier facilement le rapport dans Excel.

        Sections pour un journal Firewall :
          Résumé, Actions, Protocoles, Top IP sources, Top IP destinations,
          Top ports destination, Top utilisateurs, Top règles, Top applications.

        Sections pour un journal Pi-hole :
          Résumé, Types d'événements, Types de requêtes, Top domaines demandés,
          Top clients, Top domaines bloqués (si présents).

        Chaque classement contient au plus 20 éléments. Un fichier CSV existant
        n'est jamais écrasé.

    .PARAMETER Path
        Chemin du journal Firewall ou Pi-hole à analyser (obligatoire).

    .PARAMETER OutputPath
        Chemin du fichier CSV à créer (obligatoire).

    .EXAMPLE
        Export-FWReport -Path $logFirewall -OutputPath .\rapport_firewall.csv

        Crée le rapport résumé du journal du pare-feu.

    .EXAMPLE
        Export-FWReport -Path $logPihole1 -OutputPath .\rapport_pihole.csv

        Crée le rapport résumé du journal Pi-hole (domaines, clients, types de requêtes).

    .EXAMPLE
        Import-Csv .\rapport_firewall.csv | Where-Object Section -eq 'Top IP sources' | Format-Table

        Relit le rapport et affiche seulement la section Top IP sources.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )

    try {
        # Nombre d'elements garde dans chaque classement.
        $Top = 20

        # Refuse d'ecraser un fichier existant.
        if (Test-Path -LiteralPath $OutputPath) {
            throw "Le fichier existe déjà : $OutputPath (supprimez-le ou choisissez un autre nom)."
        }

        # Importe le journal et detecte son type (Firewall ou PiHole).
        $logs = @(Import-FWLog -Path $Path -ErrorAction Stop)
        if ($logs.Count -eq 0) {
            throw "Aucune entrée trouvée dans : $Path"
        }
        $logType = $logs[0].LogType

        # Liste qui contient toutes les lignes du rapport.
        $rows = [System.Collections.Generic.List[object]]::new()

        # Ajoute une ligne simple a la section Resume.
        function Add-SummaryRow($Element, $Value) {
            $rows.Add([PSCustomObject]@{
                Section     = 'Résumé'
                Rang        = ''
                Element     = $Element
                Nombre      = $Value
                Pourcentage = ''
            })
        }

        # Regroupe les entrees par propriete, trie du plus grand au plus petit
        # et ajoute les $Limit premiers elements a la section (0 = tous).
        # $Total sert a calculer le pourcentage.
        function Add-TopSection($Section, $Items, $Property, $Total, $Limit) {
            $groups = $Items |
                Where-Object { $_.$Property } |
                Group-Object -Property $Property -NoElement |
                Sort-Object -Property Count -Descending
            if ($Limit) { $groups = $groups | Select-Object -First $Limit }

            $rank = 0
            foreach ($group in $groups) {
                $rank++
                $rows.Add([PSCustomObject]@{
                    Section     = $Section
                    Rang        = $rank
                    Element     = $group.Name
                    Nombre      = $group.Count
                    Pourcentage = [math]::Round($group.Count * 100 / $Total, 2)
                })
            }
        }

        # ---- Rapport d'un journal du pare-feu ----
        if ($logType -eq 'Firewall') {

            $total = $logs.Count
            $times = $logs | Where-Object { $_.Time } | Sort-Object Time

            # Statistiques generales.
            Add-SummaryRow 'Type de journal'           'Firewall'
            Add-SummaryRow 'Fichier'                   (Resolve-Path -LiteralPath $Path).Path
            Add-SummaryRow 'Événements totaux'         $total
            Add-SummaryRow 'Premier événement'         $times[0].Time
            Add-SummaryRow 'Dernier événement'         $times[-1].Time
            Add-SummaryRow 'IP sources uniques'        @($logs.SourceIP      | Where-Object { $_ } | Sort-Object -Unique).Count
            Add-SummaryRow 'IP destinations uniques'   @($logs.DestinationIP | Where-Object { $_ } | Sort-Object -Unique).Count
            Add-SummaryRow 'Utilisateurs uniques'      @($logs.User          | Where-Object { $_ } | Sort-Object -Unique).Count

            # Classements (Actions et Protocoles : tous les elements).
            Add-TopSection 'Actions'               $logs 'Action'          $total 0
            Add-TopSection 'Protocoles'            $logs 'Protocol'        $total 0
            Add-TopSection 'Top IP sources'        $logs 'SourceIP'        $total $Top
            Add-TopSection 'Top IP destinations'   $logs 'DestinationIP'   $total $Top
            Add-TopSection 'Top ports destination' $logs 'DestinationPort' $total $Top
            Add-TopSection 'Top utilisateurs'      $logs 'User'            $total $Top
            Add-TopSection 'Top règles'            $logs 'RuleName'        $total $Top
            Add-TopSection 'Top applications'      $logs 'Application'     $total $Top
        }

        # ---- Rapport d'un journal Pi-hole ----
        elseif ($logType -eq 'PiHole') {

            $total   = $logs.Count
            $queries = @($logs | Where-Object { $_.Event -eq 'Query' })
            $replies = @($logs | Where-Object { $_.Event -eq 'Reply' })

            # Domaines bloques : lignes "gravity blocked", "regex blacklisted", etc.
            $blocked = @($logs | ForEach-Object {
                if ($_.RawLine -match '(?:gravity blocked|blacklisted|denied)\s+(\S+)\s+is') {
                    [PSCustomObject]@{ Domain = $matches[1] }
                }
            })

            # Statistiques generales.
            Add-SummaryRow 'Type de journal'      'Pi-hole'
            Add-SummaryRow 'Fichier'              (Resolve-Path -LiteralPath $Path).Path
            Add-SummaryRow 'Lignes totales'       $total
            Add-SummaryRow 'Requêtes DNS'         $queries.Count
            Add-SummaryRow 'Réponses DNS'         $replies.Count
            Add-SummaryRow 'Requêtes bloquées'    $blocked.Count
            Add-SummaryRow 'Clients uniques'      @($queries.ClientIP | Where-Object { $_ } | Sort-Object -Unique).Count
            Add-SummaryRow 'Domaines uniques'     @($queries.Domain   | Where-Object { $_ } | Sort-Object -Unique).Count

            # Classements (pourcentages calcules sur le nombre de requetes).
            Add-TopSection "Types d'événements"      $logs    'Event'    $total 0
            if ($queries.Count -gt 0) {
                Add-TopSection 'Types de requêtes'     $queries 'Query'    $queries.Count 0
                Add-TopSection 'Top domaines demandés' $queries 'Domain'   $queries.Count $Top
                Add-TopSection 'Top clients'           $queries 'ClientIP' $queries.Count $Top
            }
            if ($blocked.Count -gt 0) {
                Add-TopSection 'Top domaines bloqués'  $blocked 'Domain'   $blocked.Count $Top
            }
        }

        # Exporte le rapport en CSV (UTF-8 avec BOM pour que les accents s'affichent dans Excel).
        # PowerShell 5.1 : 'UTF8' ajoute le BOM. PowerShell 7 : il faut 'utf8BOM'.
        $encoding = 'UTF8'
        if ($PSVersionTable.PSVersion.Major -ge 6) { $encoding = 'utf8BOM' }
        $rows | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding $encoding -ErrorAction Stop

        # Affiche le fichier cree.
        Get-Item -LiteralPath $OutputPath -ErrorAction Stop
    }
    catch {
        Write-Error "Export-FWReport failed: $_"
    }
}
