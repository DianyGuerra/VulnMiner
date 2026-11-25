package ec.edu.espe.product;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/products")
public class ProductController {

    private Connection connection;
    private ProductRepository productRepository;

    public List<Object> searchByCategory(String category) throws Exception {
        Statement stmt = connection.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM products WHERE category = '" + category + "'");
        return mapRows(rs);
    }

    public ResultSet findBySkuSafe(String sku) throws Exception {
        PreparedStatement ps = connection.prepareStatement("SELECT id, name FROM products WHERE sku = ?");
        ps.setString(1, sku);
        return ps.executeQuery();
    }

    @GetMapping("/all")
    public List<Product> getAll(@RequestParam int size) {
        return productRepository.findAll(PageRequest.of(0, size)).getContent();
    }
}
