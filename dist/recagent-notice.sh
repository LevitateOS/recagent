# In an interactive shell: the AIs that were started for this account since the
# last time (recagent notice). In a login shell also that the person's AI is
# stopped, which every new terminal window would repeat. It says nothing when
# there is nothing to say, and gives up after two seconds.
case $- in
    *i*)
        recagent_which=--starts
        case $0 in -*) recagent_which= ;; esac
        ! shopt -q login_shell 2>/dev/null || recagent_which=
        [ ! -x /usr/bin/recagent ] || /usr/bin/recagent notice $recagent_which 2>/dev/null || :
        unset recagent_which
        ;;
esac
