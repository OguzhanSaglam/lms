// Package asset: varlık kaydı, CMDB ilişkileri ve lisans uyumu.
package asset

import (
	"context"
	"embed"
	"strings"

	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "asset", Migrations: migrations, Init: initService}

const licSQL = `SELECT l.id,l.product,l.match_pattern,l.total_seats,l.expiry_date,l.created_at,u.n AS used_seats,u.n<=l.total_seats AS compliant FROM licenses l CROSS JOIN LATERAL (SELECT count(DISTINCT device_id) AS n FROM installed_software WHERE lower(name) LIKE lower(l.match_pattern)) u WHERE l.deleted_at IS NULL`

func initService(_ context.Context, a *p.App) error {
	a.TrackDevices(func(ctx context.Context, q p.Querier, d p.DeviceRef) error {
		if d.Status == "retired" { // lisanslar serbest kalır, varlık geçmişi saklanır
			if _, err := q.Exec(ctx, "DELETE FROM installed_software WHERE device_id=$1", d.DeviceID); err != nil {
				return err
			}
			_, err := q.Exec(ctx, "UPDATE assets SET status='retired', updated_at=now() WHERE device_id=$1", d.DeviceID)
			return err
		}
		// Önceden girilmiş varlık seri no ile eşleşir; yoksa yeni kayıt açılır.
		if d.SerialNumber != "" {
			if _, err := q.Exec(ctx, "UPDATE assets SET device_id=$1 WHERE id=(SELECT id FROM assets WHERE serial_number=$2 AND device_id IS NULL AND deleted_at IS NULL ORDER BY id LIMIT 1) AND NOT EXISTS (SELECT 1 FROM assets WHERE device_id=$1)", d.DeviceID, d.SerialNumber); err != nil {
				return err
			}
		}
		_, err := q.Exec(ctx, `INSERT INTO assets(id,asset_tag,name,type,status,serial_number,device_id,site_id) VALUES($1,'LMS-'||nextval('asset_tag_seq'),$2,CASE WHEN $3 ILIKE '%server%' THEN 'server' ELSE 'computer' END,'in_use',$4,$5,nullif($6,'')::uuid)
			ON CONFLICT (device_id) DO UPDATE SET name=excluded.name, site_id=excluded.site_id, serial_number=excluded.serial_number, status=CASE WHEN assets.status IN ('in_stock','retired') THEN 'in_use' ELSE assets.status END, updated_at=now()`, p.NewID(), d.Hostname, d.OSVersion, d.SerialNumber, d.DeviceID, d.SiteID)
		return err
	})
	a.On(p.TopicInventoryUpdated, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var in struct {
			DeviceID string `json:"device_id"`
			Software []struct{ Name, Version string }
		}
		if err := e.Decode(&in); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, "DELETE FROM installed_software WHERE device_id=$1", in.DeviceID); err != nil {
			return err
		}
		names, vers := []string{}, []string{}
		for _, x := range in.Software {
			names, vers = append(names, x.Name), append(vers, x.Version)
		}
		_, err := q.Exec(ctx, "INSERT INTO installed_software SELECT $1, u.n, u.v FROM unnest($2::text[],$3::text[]) AS u(n,v) ON CONFLICT DO NOTHING", in.DeviceID, names, vers)
		return err
	})

	const assetSQL = "SELECT * FROM assets WHERE deleted_at IS NULL"
	a.Read("GET /api/v1/assets", "asset.read", func(c *p.Ctx) (any, error) {
		return c.Query(assetSQL).Eq("type", "type").Eq("status", "status").Eq("site_id", "site_id").Search("search", "asset_tag", "name", "serial_number", "user_email").Scope("site_id", "").Page()
	})
	get := func(c *p.Ctx) (string, error) {
		id, err := c.ID("id")
		if err != nil {
			return "", err
		}
		c.Target("asset", id, nil)
		var site *string
		if err := c.DB().QueryRow(c, "SELECT site_id::text FROM assets WHERE id=$1 AND deleted_at IS NULL", id).Scan(&site); err != nil {
			return "", err
		}
		if site == nil {
			return id, c.RequireGlobal()
		}
		return id, c.RequireScope(*site, nil)
	}
	a.Read("GET /api/v1/assets/{id}", "asset.read", func(c *p.Ctx) (any, error) {
		id, err := get(c)
		if err != nil {
			return nil, err
		}
		// Etki haritası: doğrudan ilişkiler ve bu varlığa zincirleme bağımlı olanlar.
		return c.One(`WITH RECURSIVE dep(id,depth) AS (SELECT $1::uuid,0 UNION SELECT r.from_asset_id, d.depth+1 FROM asset_relationships r JOIN dep d ON r.to_asset_id=d.id WHERE r.relation_type IN ('depends_on','runs_on') AND d.depth<10)
			SELECT a.*, coalesce((SELECT jsonb_agg(jsonb_build_object('id',r.id,'relation_type',r.relation_type,'from_id',f.id,'from_name',f.name,'to_id',t.id,'to_name',t.name)) FROM asset_relationships r JOIN assets f ON f.id=r.from_asset_id JOIN assets t ON t.id=r.to_asset_id WHERE a.id IN (r.from_asset_id,r.to_asset_id)),'[]') AS relationships,
			coalesce((SELECT jsonb_agg(DISTINCT x.name) FROM dep JOIN assets x ON x.id=dep.id WHERE dep.depth>0),'[]') AS impacted FROM assets a WHERE a.id=$1`, id)
	})
	type assetIn struct {
		Tag      string   `json:"asset_tag"`
		Name     string   `json:"name"`
		Type     string   `json:"type"`
		Status   string   `json:"status"`
		Serial   string   `json:"serial_number"`
		User     *string  `json:"user_email"`
		Site     *string  `json:"site_id"`
		Bought   *string  `json:"purchase_date"`
		Cost     *float64 `json:"purchase_cost"`
		Supplier string   `json:"supplier"`
		Warranty *string  `json:"warranty_end"`
	}
	read := func(c *p.Ctx) (in assetIn, err error) {
		in.Type, in.Status = "computer", "in_stock"
		if err = c.Body(&in); err != nil {
			return
		}
		if strings.TrimSpace(in.Tag) == "" || strings.TrimSpace(in.Name) == "" {
			return in, p.Invalid("asset_tag", "demirbaş no ve ad zorunlu")
		}
		if in.Site == nil {
			err = c.RequireGlobal()
		} else {
			err = c.RequireScope(*in.Site, nil)
		}
		return
	}
	a.Write("POST /api/v1/assets", "asset.manage", "asset.create", func(c *p.Ctx) (any, error) {
		in, err := read(c)
		if err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("asset", id, in)
		c.Status(201)
		return c.One("INSERT INTO assets(id,asset_tag,name,type,status,serial_number,user_email,site_id,purchase_date,purchase_cost,supplier,warranty_end) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::text::date,$10,$11,$12::text::date) RETURNING *", id, in.Tag, in.Name, in.Type, in.Status, in.Serial, in.User, in.Site, in.Bought, in.Cost, in.Supplier, in.Warranty)
	})
	a.Write("PUT /api/v1/assets/{id}", "asset.manage", "asset.update", func(c *p.Ctx) (any, error) {
		id, err := get(c)
		if err != nil {
			return nil, err
		}
		in, err := read(c)
		if err != nil {
			return nil, err
		}
		c.Target("asset", id, in)
		return c.One("UPDATE assets SET asset_tag=$2,name=$3,type=$4,status=$5,serial_number=$6,user_email=$7,site_id=$8,purchase_date=$9::text::date,purchase_cost=$10,supplier=$11,warranty_end=$12::text::date,updated_at=now() WHERE id=$1 RETURNING *", id, in.Tag, in.Name, in.Type, in.Status, in.Serial, in.User, in.Site, in.Bought, in.Cost, in.Supplier, in.Warranty)
	})
	a.Write("DELETE /api/v1/assets/{id}", "asset.manage", "asset.delete", func(c *p.Ctx) (any, error) {
		id, err := get(c)
		if err != nil {
			return nil, err
		}
		return c.One("UPDATE assets SET deleted_at=now(), device_id=NULL, asset_tag=asset_tag||' (silindi '||id||')' WHERE id=$1 RETURNING id", id)
	})
	a.Write("POST /api/v1/assets/{id}/relationships", "asset.manage", "asset.relate", func(c *p.Ctx) (any, error) {
		id, err := get(c)
		if err != nil {
			return nil, err
		}
		var in struct {
			To   string `json:"to_asset_id"`
			Type string `json:"relation_type"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if !p.IsUUID(in.To) {
			return nil, p.Invalid("to_asset_id", "varlık seçin")
		}
		c.Target("asset", id, in)
		c.Status(201)
		return c.One("INSERT INTO asset_relationships(id,from_asset_id,to_asset_id,relation_type) VALUES($1,$2,$3,$4) RETURNING *", p.NewID(), id, in.To, in.Type)
	})
	a.Read("GET /api/v1/licenses", "asset.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT * FROM ("+licSQL+") l WHERE true").Eq("compliant", "compliant").Search("search", "product").Page()
	})
	a.Write("POST /api/v1/licenses", "asset.manage", "license.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Product string  `json:"product"`
			Pattern string  `json:"match_pattern"`
			Seats   int     `json:"total_seats"`
			Expiry  *string `json:"expiry_date"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if in.Product == "" || strings.Trim(in.Pattern, "% ") == "" {
			return nil, p.Invalid("match_pattern", "ürün ve eşleşme deseni zorunlu")
		}
		id := p.NewID()
		c.Target("license", id, in)
		if _, err := c.Exec("INSERT INTO licenses(id,product,match_pattern,total_seats,expiry_date) VALUES($1,$2,$3,$4,$5::text::date)", id, in.Product, in.Pattern, in.Seats, in.Expiry); err != nil {
			return nil, err
		}
		c.Status(201)
		return c.One(licSQL+" AND l.id=$1", id)
	})
	a.Write("DELETE /api/v1/licenses/{id}", "asset.manage", "license.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("license", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		return c.One("UPDATE licenses SET deleted_at=now() WHERE id=$1 AND deleted_at IS NULL RETURNING id", id)
	})
	a.Internal("GET /internal/v1/licenses", func(c *p.Ctx) (any, error) { return c.Many(licSQL + " ORDER BY l.product") })
	return nil
}
