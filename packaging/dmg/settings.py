# Ajustes de dmgbuild (los usa scripts/package.sh). El DMG solo envuelve el .pkg:
# el servicio se instala como administrador, así que no hay "arrastrar a Aplicaciones".
# Variables (-D): pkg (ruta del .pkg), dir (esta carpeta), icon (.icns del volumen).
import os.path

NAME = "Instalar Distraction Block.pkg"

format = "UDZO"
files = [(defines["pkg"], NAME)]  # noqa: F821 (dmgbuild inyecta `defines`)
hide_extensions = [NAME]
icon = defines["icon"]  # noqa: F821
background = os.path.join(defines["dir"], "background.png")  # noqa: F821 (+ @2x)

# Marco de la ventana: 420 de contenido (el fondo) + ~32 de barra de título.
window_rect = ((200, 140), (640, 452))
default_view = "icon-view"
show_status_bar = show_tab_view = show_toolbar = show_pathbar = show_sidebar = False
icon_size = 104
text_size = 13
icon_locations = {NAME: (320, 196)}
