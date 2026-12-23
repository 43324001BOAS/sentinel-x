import platform, subprocess
def process_inventory():
    try:
        if platform.system()=="Windows":
            p=subprocess.run(["tasklist","/FO","CSV","/NH"],capture_output=True,text=True,timeout=10)
            rows=[]
            for line in p.stdout.splitlines():
                parts=[x.strip('"') for x in line.split('","')]
                if parts: rows.append({"name":parts[0],"details":parts[1:3]})
        else:
            p=subprocess.run(["ps","-eo","pid,comm,args"],capture_output=True,text=True,timeout=10)
            rows=[{"process":x[:500]} for x in p.stdout.splitlines()[1:]]
        return {"count":len(rows),"processes":rows[:500],"mode":"read-only inventory"}
    except Exception as e: return {"error":str(e)}
