// MongoDB 初始化脚本（历史遗留，仅供重建本地数据库时手动执行）。
//
// 用法（口令从环境变量读取，不要把口令写回这个文件）：
//   export GFW_MONGO_USER=admin
//   export GFW_MONGO_PWD='...'
//   mongosh --file src/Import/createDB.js
//
// 说明：这个脚本创建的是本地研究用的库与集合。仓库里的活跃链路
// （collect / calibrate / ingest）不依赖它；只有历史分析模块会连接这些集合。

const user = process.env.GFW_MONGO_USER || "admin";
const pwd = process.env.GFW_MONGO_PWD;

if (!pwd) {
  print("错误：请先设置 GFW_MONGO_PWD 环境变量，再执行本脚本。");
  quit(1);
}

// 连接到 admin 数据库
db = db.getSiblingDB("admin");

// 创建 admin 用户（已存在时会报错，可按需注释掉）
db.createUser({
  user: user,
  pwd: pwd,
  roles: [{ role: "userAdminAnyDatabase", db: "admin" }],
});

db.auth(user, pwd);

// =============== BeforeDomainChange 数据库 ===============
db = db.getSiblingDB("BeforeDomainChange");

db.createCollection("China-Mobile-DNSPoisoning");
db.createCollection("China-Mobile-GFWLocation");
db.createCollection("China-Mobile-IPBlocking");

db.createCollection("China-Telecom-IPBlocking");

db.createCollection("UCDavis-CompareGroup-DNSPoisoning");
db.createCollection("UCDavis-CompareGroup-GFWLocation");
db.createCollection("UCDavis-CompareGroup-IPBlocking");

// =============== AfterDomainChange 数据库 ===============
db = db.getSiblingDB("AfterDomainChange");

db.createCollection("China-Mobile-DNSPoisoning");
db.createCollection("China-Mobile-GFWLocation");

db.createCollection("China-Telecom-DNSPoisoning");
db.createCollection("China-Telecom-GFWLocation");
db.createCollection("China-Telecom-IPBlocking");

db.createCollection("UCDavis-Server-GFWLocation");
db.createCollection("UCDavis-Server-IPBlocking");
db.createCollection("UCDavis-Server-DNSPoisoning");

// =============== MergedDatabase ===============
// src/ingest 的真实入库目标（见 ingest_cli._make_mongo_sink）。
db = db.getSiblingDB("MergedDatabase");
db.createCollection("Ingested");
