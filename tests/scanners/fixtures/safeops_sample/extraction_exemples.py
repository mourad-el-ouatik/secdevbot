from datasets import load_dataset
from pathlib import Path

print("Téléchargement du dataset SafeOps+ (Dockerfiles)...")
# LE BON NOM DU DATASET :
ds = load_dataset("TahalliAnas/SafeOps", split="train")

out_dir = Path("tests/fixtures/safeops_sample/vulnerable")
out_dir.mkdir(parents=True, exist_ok=True)

count = 0
for item in ds:
    if count >= 10:
        break
    
    # Dans ce dataset, le code vulnérable est dans la colonne "input"
    code = item.get("input")
    
    if code and "FROM" in code:
        sample_dir = out_dir / f"sample_{count}"
        sample_dir.mkdir(exist_ok=True)
        
        filename = sample_dir / "Dockerfile"
        filename.write_text(code, encoding="utf-8")
        count += 1

print(f"✅ {count} vrais fichiers Dockerfile extraits dans {out_dir}")