bind_socket = "*:11333";
task_timeout = 25s;
count = 1;
.include(try=true; priority=30) "$LOCAL_CONFDIR/override.d/worker-normal.custom.inc"
