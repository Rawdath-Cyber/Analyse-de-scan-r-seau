
import csv
from datetime import datetime
import socket

def verifier_hote_tcp(ip, port=80, timeout=0.4):
    """Retourne True si une connexion TCP aboutit sur (ip, port)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((ip, port)) == 0
    except socket.error:
        return False
    finally:
        sock.close()

def decouvrir_hotes(prefixe_reseau, debut=1, fin=254, ports_sonde=(80, 443, 22, 445), timeout=0.15):
    """Parcourt une plage d'IPv4 (ex: 192.168.100.1 à .254) et retourne les IP actives."""
    hotes_actifs = []
    for dernier_octet in range(debut, fin + 1):
        ip = f"{prefixe_reseau}.{dernier_octet}"
        print(f"Test de {ip}...", end="\r", flush=True)
        for port in ports_sonde:
            if verifier_hote_tcp(ip, port=port, timeout=timeout):
                hotes_actifs.append(ip)
                break
    print(" " * 35, end="\r", flush=True)
    return hotes_actifs

def identifier_service_tcp(port):
    """Retourne le nom du service standard associé à un port TCP."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "inconnu"

def recuperer_banniere(ip, port, timeout=0.6):
    """Tente de récupérer une bannière ou un indice de version sur un port TCP ouvert."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        if port in (80, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        donnees = sock.recv(1024)
        texte = donnees.decode("utf-8", errors="ignore").strip()
        if not texte:
            return "Non exposée"
        return texte.splitlines()[0][:100]
    except socket.timeout:
        return "Délai dépassé"
    except socket.error:
        return "Indisponible"
    finally:
        sock.close()

def scanner_ports(ip, ports, timeout=0.3):
    """Scanne une liste de ports TCP sur une IP et retourne les détails des ports ouverts."""
    ports_ouverts = []
    for port in ports:
        if verifier_hote_tcp(ip, port=port, timeout=timeout):
            ports_ouverts.append({
                "port": port,
                "protocole": "TCP",
                "service": identifier_service_tcp(port),
                "version": recuperer_banniere(ip, port),
            })
    return ports_ouverts

def exporter_csv(resultats, nom_fichier=None):
    """Enregistre la liste des résultats du scan dans un fichier CSV."""
    if not resultats:
        print("\n[!] Aucune donnée de port ouvert à exporter dans le CSV.", flush=True)
        return
    if nom_fichier is None:
        horodatage_fichier = datetime.now().strftime("%Y%m%d_%H%M%S")
        nom_fichier = f"rapport_scan_{horodatage_fichier}.csv"
    colonnes = ["date_scan", "adresse_ip", "port", "protocole", "service", "version"]
    try:
        with open(nom_fichier, mode="w", newline="", encoding="utf-8") as fichier:
            ecrivain = csv.DictWriter(fichier, fieldnames=colonnes)
            ecrivain.writeheader()
            ecrivain.writerows(resultats)
        print(f"\n[+] Rapport exporté avec succès dans le fichier : {nom_fichier}", flush=True)
    except IOError as e:
        print(f"\n[!] Erreur lors de l'écriture du fichier CSV : {e}", flush=True)

def afficher_rapport(prefixe_reseau, ports_cibles):
    """Exécute la découverte d'hôtes, le scan de ports, affiche et exporte le résultat."""
    print(f"\n[1/2] Recherche des hôtes actifs sur {prefixe_reseau}.1-254...", flush=True)
    hotes = decouvrir_hotes(prefixe_reseau)
    if not hotes:
        print("Aucun hôte actif détecté sur les ports sondés.", flush=True)
        return
    print(f"{len(hotes)} hôte(s) actif(s) détecté(s) : {', '.join(hotes)}", flush=True)
    print("\n[2/2] Analyse des ports, protocoles et services...", flush=True)
    horodatage_scan = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    donnees_a_exporter = []
    for ip in hotes:
        print(f"\n=== Hôte : {ip} ===", flush=True)
        ouverts = scanner_ports(ip, ports_cibles)
        if not ouverts:
            print("  Aucun port ouvert détecté dans la liste cible.", flush=True)
            continue
        for entree in ouverts:
            version_lue = entree.get("version", "Non disponible")
            print(
                f"  - Port {entree['port']} | Protocole : {entree['protocole']} | "
                f"Service : {entree['service']} | Bannière/Version : {version_lue}",
                flush=True,
            )
            donnees_a_exporter.append({
                "date_scan": horodatage_scan,
                "adresse_ip": ip,
                "port": entree["port"],
                "protocole": entree["protocole"],
                "service": entree["service"],
                "version": version_lue,
            })

    exporter_csv(donnees_a_exporter)

def main():
    print("=== Outil de scan réseau (usage strictement autorisé) ===", flush=True)
    prefixe = input("Entrez le préfixe réseau (ex: 192.168.1) : ").strip()
    ports_courants = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 8080]
    if not prefixe:
        print("Préfixe vide. Fin du programme.", flush=True)
        return
    afficher_rapport(prefixe, ports_courants)
if __name__ == "__main__":
    main()