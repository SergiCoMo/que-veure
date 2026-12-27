# Què veure

Pàgina publicada amb GitHub Pages: https://sergicomo.github.io/que-veure/

Les pàgines (`index.html` i `tv/index.html`) estan xifrades: només s'obren amb la clau d'accés, i ni la pàgina ni aquest repositori en mostren el contingut sense la clau. La clau no és al repositori.

## Editar-la

```
python3 eines/xifra.py desxifra index.html > /tmp/index.html
python3 eines/xifra.py desxifra tv/index.html > /tmp/tv.html
# ... edita /tmp/index.html o /tmp/tv.html ...
python3 eines/xifra.py xifra /tmp/index.html index.html /tmp/tv.html tv/index.html
```

L'eina demana la clau (o la llegeix de la variable `QV_CLAU`). Xifra sempre les dues pàgines juntes.
