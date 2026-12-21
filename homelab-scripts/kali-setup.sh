#!/usr/bin/env bash
# simple-setup.sh
#
# Installs: tmux, zsh + Oh My Zsh (theme: robbyrussell, plugin: git),
#           Sublime Text, Flameshot, Joplin.
#
# Run as your normal user (not root). It asks for your sudo password.
#   bash simple-setup.sh

set -uo pipefail

FAILED=()
log() { printf '\n==> %s\n' "$*"; }

# ---- apt packages: tmux, zsh, git, flameshot, flatpak ---------------------

log "Installing tmux, zsh, git, flameshot, flatpak"
sudo apt-get update || echo "    [!] apt update failed; using cached lists"
for pkg in tmux zsh git curl flameshot flatpak; do
    sudo apt-get install -y "$pkg" >/dev/null 2>&1 && echo "    ok: $pkg" || { FAILED+=("$pkg"); echo "    [!] failed: $pkg"; }
done

# ---- Oh My Zsh + zsh config ------------------------------------------------

log "Oh My Zsh"
if [[ ! -d $HOME/.oh-my-zsh ]]; then
    git clone --depth 1 https://github.com/ohmyzsh/ohmyzsh.git "$HOME/.oh-my-zsh" \
        && echo "    installed" || FAILED+=("oh-my-zsh")
else
    echo "    already installed"
fi

log "~/.zshrc (theme robbyrussell, plugin git)"
if [[ -f $HOME/.zshrc ]]; then
    cp "$HOME/.zshrc" "$HOME/.zshrc.bak.$(date +%Y%m%d-%H%M%S)"
    echo "    existing .zshrc backed up"
fi
cat > "$HOME/.zshrc" <<'EOF'
# Path to Oh My Zsh
export ZSH="$HOME/.oh-my-zsh"

ZSH_THEME="robbyrussell"
plugins=(git)

source $ZSH/oh-my-zsh.sh

export PATH="$HOME/.local/bin:$PATH"
EOF
echo "    written"

log "Default shell -> zsh"
if [[ $(getent passwd "$USER" | cut -d: -f7) != /usr/bin/zsh ]]; then
    chsh -s /usr/bin/zsh || echo "    [!] run 'chsh -s /usr/bin/zsh' manually"
fi

# ---- Sublime Text (official apt repo) -------------------------------------

log "Sublime Text"
if command -v subl >/dev/null || command -v sublime_text >/dev/null; then
    echo "    already installed"
else
    if curl -fsSL https://download.sublimetext.com/sublimehq-pub.gpg \
        | sudo gpg --dearmor -o /usr/share/keyrings/sublimehq-archive.gpg; then
        echo "deb [signed-by=/usr/share/keyrings/sublimehq-archive.gpg] https://download.sublimetext.com/ apt/stable/" \
            | sudo tee /etc/apt/sources.list.d/sublime-text.list >/dev/null
        sudo apt-get update >/dev/null && sudo apt-get install -y sublime-text \
            && echo "    installed" || FAILED+=("sublime-text")
    else
        FAILED+=("sublime-text (key download failed)")
    fi
fi

# ---- Joplin (Flathub, the officially supported Linux package) -------------

log "Joplin"
sudo flatpak remote-add --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
if flatpak info net.cozic.joplin_desktop >/dev/null 2>&1; then
    echo "    already installed"
else
    sudo flatpak install -y flathub net.cozic.joplin_desktop \
        && echo "    installed" || FAILED+=("joplin")
fi

# ---- RDP (xrdp + XFCE, same as this VM) -----------------------------------

log "RDP (xrdp on port 3389, XFCE session)"
sudo apt-get install -y xrdp xorgxrdp >/dev/null 2>&1 && echo "    ok: xrdp, xorgxrdp" \
    || { FAILED+=("xrdp"); echo "    [!] failed: xrdp/xorgxrdp"; }

# xrdp needs read access to the TLS key
sudo adduser xrdp ssl-cert >/dev/null 2>&1 || true

# Start XFCE for RDP logins (this VM uses startxfce4)
if [[ ! -f $HOME/.xsession ]] || ! grep -q startxfce4 "$HOME/.xsession"; then
    echo "startxfce4" > "$HOME/.xsession"
    chmod +x "$HOME/.xsession"
    echo "    wrote ~/.xsession"
else
    echo "    ~/.xsession already starts XFCE"
fi

sudo systemctl enable --now xrdp >/dev/null 2>&1 \
    && echo "    xrdp enabled and running" || FAILED+=("xrdp service")

# ---- Summary --------------------------------------------------------------

echo
if (( ${#FAILED[@]} )); then
    echo "Finished with problems:"
    printf '    - %s\n' "${FAILED[@]}"
else
    echo "All done. Log out and back in so zsh becomes your login shell."
fi
echo "Run tmux to start tmux. Run flameshot (or bind it to a key) for screenshots. Joplin is in your app menu."
echo "RDP: connect to this VM's IP on port 3389 with an RDP client. Your Linux login is used."
echo "     Only expose port 3389 on a trusted network."
