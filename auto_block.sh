
echo "=============================="
echo "Auto Blocking Script Started"
echo "Time: $(date)"
echo "=============================="

# Path to your local log file
INPUT_LOG="/home/cloudera/apache_logs.txt"

# Step 0: Copy latest log file to HDFS
echo "Uploading latest log file to HDFS..."
hdfs dfs -put -f $INPUT_LOG /logs/current_log/

# Step 1: Run Pig script
echo "Cleaning old Pig output..."
hdfs dfs -rm -r -f /logs/final_suspicious_ips

echo "Running Pig analysis..."
pig -param INPUT=/logs/current_log/apache_logs.txt /home/cloudera/detect_sus_ips.pig

# Step 2: Remove previous local output
rm -f /home/cloudera/blocklist_only_ips.txt

# Step 3: Download Pig output
echo "Fetching suspicious IPs..."
hdfs dfs -get /logs/final_suspicious_ips/part-r-00000 /home/cloudera/blocklist_only_ips.txt

# Step 4: Extract only IPs (remove any counts)
awk '{print $1}' /home/cloudera/blocklist_only_ips.txt > /home/cloudera/blocklist_only_ips.txt.tmp
mv /home/cloudera/blocklist_only_ips.txt.tmp /home/cloudera/blocklist_only_ips.txt

# Step 5: Block IPs
echo "Blocking suspicious IPs..."
while read ip; do
  sudo iptables -A INPUT -s "$ip" -j DROP
done < /home/cloudera/blocklist_only_ips.txt

echo "Blocking process complete at $(date)" >> /home/cloudera/blocking_log.txt
echo "✅ Automation complete: Suspicious IPs detected and blocked."
