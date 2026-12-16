<img width="2720" height="1504" alt="laboratorio_soc_e_catena_attacco" src="https://github.com/user-attachments/assets/293329ce-2228-418b-b5dd-0b1c40c0d1ba" />
# Detection-engineering-in-un-laboratorio-SOC
Detection engineering in un laboratorio SOC: analisi di un attacco simulato, sviluppo di regole SIEM e procedure di remediation
Detection engineering in un laboratorio SOC: analisi di un attacco simulato, sviluppo di regole SIEM e procedure di remediation", è stata un'esperienza molto formativa. Ho costruito un piccolo SOC con due macchine virtuali: un endpoint Windows con Sysmon e agent Wazuh, e un endpoint Ubuntu con Wazuh manager, dashboard e server HTTP per la simulazione dell'attacco. Poi ho simulato un incidente basato su tecniche reali, dall'email di phishing fino al download dell'eseguibile, e l'ho analizzato in ogni fase.
Come esempio concreto, ecco una regola di detection per la fase "Esecuzione" della catena, cioè un eseguibile avviato dalla cartella Downloads. È il tipo di regola che si scrive in un laboratorio come il tuo, a partire dagli eventi Sysmon (Event ID 1, creazione di processo):

xml
<group name="sysmon,custom_detection,">
  <rule id="100100" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\Users\\[^\\]+\\Downloads\\.+\.exe$</field>
    <description>Eseguibile avviato dalla cartella Downloads (possibile payload da phishing)</description>
    <mitre>
      <id>T1204.002</id>
    </mitre>
  </rule>
</group>

La regola scatta quando un .exe parte da Downloads, un comportamento tipico di chi apre un allegato o scarica un file da un link di phishing. Il livello 10 genera un alert ben visibile nella dashboard.

Un esempio di remediation collegata alla regola:

Contenimento: isolare l'endpoint e terminare il processo sospetto.
Analisi: calcolare l'hash del file e verificarlo, ricostruendo la timeline con i log Sysmon (download, creazione del processo, connessioni di rete).
Prevenzione: bloccare l'esecuzione da cartelle utente (AppLocker o policy equivalenti) e filtrare l'URL o il dominio sul server di posta.
