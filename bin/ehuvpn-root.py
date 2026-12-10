# Lanzador que ejecuta root vía sudo sin contraseña. Lo copia `ehuvpn instalar`
# a /usr/local/lib/ehuvpn (propiedad de root): sudo solo ejecuta esa copia, que
# tu usuario no puede modificar. Se lanza con /usr/bin/python3 -I (aislado: no
# mira el directorio actual, PYTHONPATH ni site-packages del usuario).
import sys

sys.path.insert(0, "/usr/local/lib/ehuvpn")
from fortivpn.cli import main  # noqa: E402

sys.exit(main())
