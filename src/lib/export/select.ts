// Вибірка експорту живе окремою константою, бо її читає ще й гард колонок
// (`select-columns.test.ts`), а ретрай без опційних колонок (043/064) мусить
// знімати їх саме з неї.
export const EXPORT_SELECT = 'id,db_id,owner_id,name,floor,status,area_useful,area_total,area_basis,rent_type,rent_rate,utilities_rate,has_parking,parking_spaces,description,address,utilities,sale_price,tenant_name,landlord_name,lease_start_date,lease_end_date,sort_order,created_at,updated_at,photos:property_photos(id,property_id,storage_path,sort_order,created_at)'
