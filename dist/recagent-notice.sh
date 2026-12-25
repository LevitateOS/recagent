# In an interactive shell: the AIs that were started for this account since the
# last time (recagent notice). In a login shell also that the person's AI is
# stopped, which every new terminal window would repeat. It says nothing when
# there is nothing to say, and gives up after two seconds.
case $- in
    *i*)
        recagent_which=--starts
        case $0 in -*) recagent_which= ;; esac
        ! shopt -q login_shell 2>/dev/null || recagent_which=
        # A plain sh reads this at a login and never otherwise.
        [ -n "${BASH_VERSION-}${ZSH_VERSION-}${KSH_VERSION-}" ] || recagent_which=
        if [ -x /usr/bin/recagent ] && [ -d /var/lib/recagent ]; then
            /usr/bin/recagent notice $recagent_which 2>/dev/null || :
        fi
        unset recagent_which
        ;;
esac
