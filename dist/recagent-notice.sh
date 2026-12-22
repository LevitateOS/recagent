# At a login: the AIs that were started for this account since the last one
# (recagent notice). It says nothing when there are none, and gives up after two
# seconds.
case $- in
    *i*) [ ! -x /usr/bin/recagent ] || /usr/bin/recagent notice 2>/dev/null || : ;;
esac
