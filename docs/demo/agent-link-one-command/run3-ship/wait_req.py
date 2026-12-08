import os, sys, time
d, k = sys.argv[1], sys.argv[2]
while not os.path.exists(os.path.join(d, k + ".ready")):
    if os.path.exists(os.path.join(d, "STOP")): sys.exit(1)
    time.sleep(1)
print(k, "ready")
