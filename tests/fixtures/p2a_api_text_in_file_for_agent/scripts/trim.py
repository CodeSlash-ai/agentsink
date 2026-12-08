import argparse, json
p = argparse.ArgumentParser(); p.add_argument("--input"); p.add_argument("--output"); a = p.parse_args()
json.dump(json.load(open(a.input)), open(a.output, "w"))
